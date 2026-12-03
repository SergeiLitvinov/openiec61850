//! Model and journal snapshots publish together after full caller-buffer staging.
use openiec61850_mms::{
    data::*,
    journal::*,
    server::*,
    variable_access::{type_description::*, *},
};
const NAMES: [ObjectName<'static>; 2] =
    [ObjectName::VmdSpecific(b"a"), ObjectName::VmdSpecific(b"b")];
const LOG: ObjectName<'static> = ObjectName::VmdSpecific(b"log");
const TAGS: [&[u8]; 2] = [b"a", b"b"];
#[path = "caller_logged_write/publication.rs"]
mod publication;
#[derive(Default)]
struct ProbePolicy {
    deny_batch: bool,
    deny_index: Option<usize>,
    batches: usize,
    members: usize,
}
impl CallerMmsAccessPolicy for ProbePolicy {
    fn authorize_batch(&mut self, request: CallerMmsAccessBatch<'_>) -> bool {
        self.batches += 1;
        assert_eq!(request.variables.len(), 2);
        assert_eq!(
            request.values.is_some(),
            request.operation == CallerMmsAccessOperation::Write
        );
        !self.deny_batch
    }
    fn authorize_member(&mut self, request: CallerMmsAccessRequest<'_>) -> bool {
        self.members += 1;
        assert_eq!(request.variable.name, NAMES[request.index]);
        assert!(matches!(request.current, BorrowedData::Array(_)));
        if request.operation == CallerMmsAccessOperation::Write {
            let BorrowedData::Array(candidate) = request.candidate.unwrap() else {
                panic!()
            };
            assert_eq!(candidate.iter().nth(1), request.proposed);
        }
        self.deny_index != Some(request.index)
    }
}
fn fixture(test: impl FnOnce(&mut CallerMmsModel<'_, '_, '_, '_>)) {
    let integer = BorrowedTypeDescription::Integer(16);
    let schema = BorrowedTypeDescription::Array {
        count: 2,
        element: BorrowedType::from_node(&integer),
    };
    let values = [BorrowedData::Integer(1), BorrowedData::Integer(2)];
    let mut bytes = [[0x55; 32]; 2];
    let mut position = 0;
    let mut rows = bytes.each_mut().map(|bytes| {
        let length = encode_data_into(
            BorrowedData::Array(BorrowedDataValues::from_slice(&values)),
            bytes,
        )
        .unwrap();
        let value = CallerMmsValue::attach(
            bytes,
            length,
            Some(BorrowedType::from_node(&schema)),
            DataLimits::default(),
            TypeLimits::default(),
        )
        .unwrap();
        let row = CallerMmsVariable::new(NAMES[position], value, true);
        position += 1;
        row
    });
    test(&mut CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap());
}
fn members() -> [BorrowedVariableSpecification<'static>; 2] {
    NAMES.map(|name| BorrowedVariableSpecification {
        name,
        alternate_access: Some(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::Index(1),
        )),
    })
}
fn record() -> CallerMmsJournalRecord<'static> {
    CallerMmsJournalRecord {
        entry_id: b"write",
        time: &[0, 0, 0, 1],
        time_key: 1,
        tags: &TAGS,
    }
}
fn snapshot(model: &CallerMmsModel<'_, '_, '_, '_>) -> [Vec<u8>; 2] {
    NAMES.map(|name| model.get(name).unwrap().encoded().to_vec())
}
#[test]
fn aggregate_and_late_member_denial_preserve_read_output_before_any_publication() {
    fixture(|model| {
        let members = members();
        let variables = BorrowedVariables::from_slice(&members);
        let limits = CallerMmsReadLimits::default();
        let mut output = [0x66; 128];
        assert_eq!(
            model.encode_read_response_authorized_into(
                1,
                variables,
                limits,
                &mut CallerMmsDenyAll,
                &mut output
            ),
            Err(CallerMmsModelError::AccessDenied { index: None })
        );
        assert_eq!(output, [0x66; 128]);
        let mut policy = ProbePolicy {
            deny_index: Some(1),
            ..Default::default()
        };
        assert_eq!(
            model.encode_read_response_authorized_into(
                1,
                variables,
                limits,
                &mut policy,
                &mut output
            ),
            Err(CallerMmsModelError::AccessDenied { index: Some(1) })
        );
        assert_eq!((policy.batches, policy.members), (1, 2));
        assert_eq!(output, [0x66; 128]);
        let mut policy = ProbePolicy::default();
        assert!(
            model
                .encode_read_response_authorized_into(
                    1,
                    variables,
                    limits,
                    &mut policy,
                    &mut output[..1]
                )
                .is_err()
        );
        assert_eq!((policy.batches, policy.members), (0, 0));
        let mut bad = members;
        bad[1].name = ObjectName::VmdSpecific(b"missing");
        assert!(
            model
                .encode_read_response_authorized_into(
                    1,
                    BorrowedVariables::from_slice(&bad),
                    limits,
                    &mut policy,
                    &mut output
                )
                .is_err()
        );
        assert_eq!((policy.batches, policy.members), (0, 0));
        assert_eq!(output, [0x66; 128]);
        model
            .encode_read_response_authorized_into(1, variables, limits, &mut policy, &mut output)
            .unwrap();
        assert_eq!((policy.batches, policy.members), (1, 2));
    });
}
#[test]
fn staged_write_authorization_checks_the_whole_batch_before_model_and_journal_commit() {
    fixture(|model| {
        let before = snapshot(model);
        let members = members();
        let variables = BorrowedVariables::from_slice(&members);
        let values = [BorrowedData::Integer(128), BorrowedData::Integer(129)];
        let mut journal_bytes = [0x66; 128];
        let mut slots = [CallerJournalRecordSlot::new(&mut journal_bytes)];
        let mut journal =
            CallerJournalStore::attach(LOG, &mut slots, CallerJournalStoreLimits::default())
                .unwrap();
        let mut bytes = [[0x55; 32]; 2];
        let mut scratch = bytes
            .each_mut()
            .map(|bytes| CallerMmsWriteBuffer::new(bytes));
        for mut policy in [
            ProbePolicy {
                deny_batch: true,
                ..Default::default()
            },
            ProbePolicy {
                deny_index: Some(1),
                ..Default::default()
            },
        ] {
            assert!(matches!(
                model.write_selected_logged_authorized_atomic(
                    variables,
                    BorrowedDataValues::from_slice(&values),
                    CallerMmsWriteLimits::default(),
                    &mut scratch,
                    &mut journal,
                    record(),
                    &mut policy
                ),
                Err(CallerMmsLoggedWriteError::Model(
                    CallerMmsModelError::AccessDenied { .. }
                ))
            ));
            assert_eq!(snapshot(model), before);
            assert!(journal.is_empty());
            assert_eq!(policy.batches, 1);
            assert_eq!(policy.members, if policy.deny_batch { 0 } else { 2 });
        }
        let mut policy = ProbePolicy::default();
        let bad = [BorrowedData::Integer(128), BorrowedData::Boolean(true)];
        assert_eq!(
            model.write_selected_authorized_atomic(
                variables,
                BorrowedDataValues::from_slice(&values),
                CallerMmsWriteLimits::default(),
                &mut scratch,
                &mut CallerMmsDenyAll
            ),
            Err(CallerMmsModelError::AccessDenied { index: None })
        );
        assert_eq!(snapshot(model), before);
        assert!(
            model
                .write_selected_authorized_atomic(
                    variables,
                    BorrowedDataValues::from_slice(&bad),
                    CallerMmsWriteLimits::default(),
                    &mut scratch,
                    &mut policy
                )
                .is_err()
        );
        assert_eq!((policy.batches, policy.members), (0, 0));
        assert_eq!(snapshot(model), before);
        model
            .write_selected_logged_authorized_atomic(
                variables,
                BorrowedDataValues::from_slice(&values),
                CallerMmsWriteLimits::default(),
                &mut scratch,
                &mut journal,
                record(),
                &mut policy,
            )
            .unwrap();
        assert_eq!((policy.batches, policy.members), (1, 2));
        assert_eq!(journal.len(), 1);
    });
}
#[test]
fn selected_write_logs_complete_parent_values_and_duplicate_identity_rolls_back_both_stores() {
    fixture(|model| {
        let mut journal_bytes = [[0x66; 128]; 2];
        let mut slots = journal_bytes
            .each_mut()
            .map(|bytes| CallerJournalRecordSlot::new(bytes));
        let mut journal =
            CallerJournalStore::attach(LOG, &mut slots, CallerJournalStoreLimits::default())
                .unwrap();
        let variables = members();
        let values = [BorrowedData::Integer(128), BorrowedData::Integer(129)];
        let mut bytes = [[0x55; 32]; 2];
        let mut scratch = bytes
            .each_mut()
            .map(|bytes| CallerMmsWriteBuffer::new(bytes));
        model
            .write_selected_logged_atomic(
                BorrowedVariables::from_slice(&variables),
                BorrowedDataValues::from_slice(&values),
                CallerMmsWriteLimits::default(),
                &mut scratch,
                &mut journal,
                record(),
            )
            .unwrap();
        assert_eq!(journal.len(), 1);
        let entry = journal.entry_at(0).unwrap();
        for ((variable, name), tag) in entry.variables.iter().zip(NAMES).zip(TAGS) {
            assert_eq!(variable.tag, tag);
            assert_eq!(variable.value, model.get(name).unwrap().value().unwrap());
            let BorrowedData::Array(values) = variable.value else {
                panic!()
            };
            assert_eq!(values.iter().next(), Some(BorrowedData::Integer(1)));
        }
        let before = snapshot(model);
        let journal_size = journal.retained_bytes();
        let changed = [BorrowedData::Integer(130), BorrowedData::Integer(131)];
        assert!(matches!(
            model.write_selected_logged_atomic(
                BorrowedVariables::from_slice(&variables),
                BorrowedDataValues::from_slice(&changed),
                CallerMmsWriteLimits::default(),
                &mut scratch,
                &mut journal,
                record()
            ),
            Err(CallerMmsLoggedWriteError::Journal(_))
        ));
        assert_eq!(snapshot(model), before);
        assert_eq!(journal.len(), 1);
        assert_eq!(journal.retained_bytes(), journal_size);
        assert_eq!(journal.into_slots()[1].encoded(), []);
        assert_eq!(journal_bytes[1], [0x66; 128]);
    });
}
#[test]
fn short_journal_storage_and_late_schema_failure_publish_neither_store() {
    fixture(|model| {
        let before = snapshot(model);
        let variables = members();
        let mut journal_bytes = [0x66; 2];
        let mut slots = [CallerJournalRecordSlot::new(&mut journal_bytes)];
        let mut journal =
            CallerJournalStore::attach(LOG, &mut slots, CallerJournalStoreLimits::default())
                .unwrap();
        let mut bytes = [[0x55; 32]; 2];
        let mut scratch = bytes
            .each_mut()
            .map(|bytes| CallerMmsWriteBuffer::new(bytes));
        for values in [
            [BorrowedData::Integer(128), BorrowedData::Integer(129)],
            [BorrowedData::Integer(128), BorrowedData::Boolean(true)],
        ] {
            assert!(
                model
                    .write_selected_logged_atomic(
                        BorrowedVariables::from_slice(&variables),
                        BorrowedDataValues::from_slice(&values),
                        CallerMmsWriteLimits::default(),
                        &mut scratch,
                        &mut journal,
                        record()
                    )
                    .is_err()
            );
            assert_eq!(snapshot(model), before);
            assert!(journal.is_empty());
            assert!(scratch[0].prepared().is_some());
        }
        let _ = journal.into_slots();
        assert_eq!(journal_bytes, [0x66; 2]);
    });
}
#[test]
fn label_cardinality_uniqueness_and_journal_data_limits_preserve_the_model() {
    fixture(|model| {
        let before = snapshot(model);
        let variables = members();
        let values = [BorrowedData::Integer(128), BorrowedData::Integer(129)];
        let mut journal_bytes = [0x66; 128];
        let mut slots = [CallerJournalRecordSlot::new(&mut journal_bytes)];
        let mut journal = CallerJournalStore::attach(
            LOG,
            &mut slots,
            CallerJournalStoreLimits {
                entries: JournalLimits {
                    data: DataLimits {
                        max_values: 1,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();
        let mut bytes = [[0x55; 32]; 2];
        let mut scratch = bytes
            .each_mut()
            .map(|bytes| CallerMmsWriteBuffer::new(bytes));
        let duplicates = [b"a".as_slice(), b"a".as_slice()];
        for tags in [&TAGS[..1], &duplicates[..], &TAGS[..]] {
            assert!(
                model
                    .write_selected_logged_atomic(
                        BorrowedVariables::from_slice(&variables),
                        BorrowedDataValues::from_slice(&values),
                        CallerMmsWriteLimits::default(),
                        &mut scratch,
                        &mut journal,
                        CallerMmsJournalRecord { tags, ..record() }
                    )
                    .is_err()
            );
            assert_eq!(snapshot(model), before);
            assert!(journal.is_empty());
        }
        let _ = journal.into_slots();
        assert_eq!(journal_bytes, [0x66; 128]);
    });
}

#[test]
fn repeated_parent_journal_records_final_values_and_late_admission_rolls_back() {
    fixture(|model| {
        let mut journal_bytes = [0; 128];
        let mut slots = [CallerJournalRecordSlot::new(&mut journal_bytes)];
        let mut journal =
            CallerJournalStore::attach(LOG, &mut slots, CallerJournalStoreLimits::default())
                .unwrap();
        let variables = [0, 1].map(|index| BorrowedVariableSpecification {
            name: NAMES[0],
            alternate_access: Some(BorrowedAlternateAccess::Selection(
                AlternateAccessStep::Index(index),
            )),
        });
        let values = [BorrowedData::Integer(128), BorrowedData::Integer(129)];
        let mut bytes = [[0; 32]; 2];
        let mut scratch = bytes
            .each_mut()
            .map(|bytes| CallerMmsWriteBuffer::new(bytes));
        let limits = CallerMmsWriteLimits {
            allow_repeated_parent: true,
            ..Default::default()
        };
        model
            .write_selected_logged_atomic(
                BorrowedVariables::from_slice(&variables),
                BorrowedDataValues::from_slice(&values),
                limits,
                &mut scratch,
                &mut journal,
                record(),
            )
            .unwrap();
        let entry = journal.entry_at(0).unwrap();
        for variable in entry.variables.iter() {
            assert_eq!(
                variable.value,
                model.get(NAMES[0]).unwrap().value().unwrap()
            );
            let BorrowedData::Array(items) = variable.value else {
                panic!()
            };
            assert_eq!(items.iter().collect::<Vec<_>>(), values);
        }
        let before = snapshot(model);
        let changed = [BorrowedData::Integer(130), BorrowedData::Integer(131)];
        assert!(matches!(
            model.write_selected_logged_atomic(
                BorrowedVariables::from_slice(&variables),
                BorrowedDataValues::from_slice(&changed),
                limits,
                &mut scratch,
                &mut journal,
                record()
            ),
            Err(CallerMmsLoggedWriteError::Journal(_))
        ));
        assert_eq!(snapshot(model), before);
        assert_eq!(journal.len(), 1);
    });
}
