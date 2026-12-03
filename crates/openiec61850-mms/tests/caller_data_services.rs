//! Ready protected data services: preflight, local transaction atomicity and unsupported profiles.
use core::cell::Cell;
use openiec61850_mms::{
    data::*,
    runner::BorrowedMmsRequest,
    server::*,
    variable_access::{
        type_description::{BorrowedType, BorrowedTypeDescription, TypeLimits},
        *,
    },
};
const NAMES: [ObjectName<'static>; 2] =
    [ObjectName::VmdSpecific(b"a"), ObjectName::VmdSpecific(b"b")];
#[path = "caller_data_services/process.rs"]
mod process;
#[path = "caller_data_services/publication.rs"]
mod publication;
#[test]
fn returned_read_specification_preflights_complete_output_before_policy() {
    for deny in [None, Some(1)] {
        fixture(deny, |services, calls| {
            let variables = BorrowedVariables::from_names(&NAMES);
            let request = BorrowedServerRequest {
                invoke_id: 129,
                value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                    specification_with_result: true,
                    variables: BorrowedVariableAccess::ListOfVariables(variables),
                }),
            };
            let values = [BorrowedAccessResult::Success(BorrowedData::Integer(1)); 2];
            let expected = BorrowedReadResponse {
                variables: Some(BorrowedVariableAccess::ListOfVariables(variables)),
                results: BorrowedAccessResults::from_slice(&values),
            };
            let mut wire = [0; 128];
            let required = encode_read_response_with_specification_into(
                129,
                expected,
                VariableAccessLimits::default(),
                &mut wire,
            )
            .unwrap();
            for capacity in 0..required {
                let mut output = [0x66; 128];
                assert!(
                    services
                        .handle_service(request, &mut output[..capacity])
                        .is_err()
                );
                assert_eq!(calls.get(), 0);
                assert_eq!(output, [0x66; 128]);
            }
            let mut output = [0x66; 128];
            let reply = services.handle_service(request, &mut output);
            if deny.is_some() {
                assert_eq!(
                    reply,
                    Err(CallerMmsDataServiceError::Model(
                        CallerMmsModelError::AccessDenied { index: Some(1) }
                    ))
                );
                assert_eq!(output, [0x66; 128]);
            } else {
                assert_eq!(reply.unwrap(), required);
                assert_eq!(&output[..required], &wire[..required]);
                assert_eq!(
                    decode_read_response_with_specification_borrowed(
                        &output[..required],
                        VariableAccessLimits::default()
                    )
                    .unwrap(),
                    (129, expected)
                );
                assert!(output[required..].iter().all(|byte| *byte == 0x66));
            }
            assert_eq!(calls.get(), 3);
        });
    }
}

#[test]
fn returned_specification_quotas_fail_before_access_callbacks() {
    fixture(None, |services, calls| {
        let mut policy = Policy {
            calls,
            deny: None,
            engineering: false,
        };
        for limits in [
            VariableAccessLimits {
                max_identifier_length: 0,
                ..Default::default()
            },
            VariableAccessLimits {
                max_items: 1,
                ..Default::default()
            },
        ] {
            let mut output = [0x66; 128];
            assert!(
                services
                    .model()
                    .encode_read_response_with_specification_authorized_into(
                        129,
                        BorrowedVariables::from_names(&NAMES),
                        CallerMmsReadLimits::default(),
                        limits,
                        &mut policy,
                        &mut output,
                    )
                    .is_err()
            );
            assert_eq!(calls.get(), 0);
            assert_eq!(output, [0x66; 128]);
        }
    });
}
#[test]
fn incompatible_read_response_profile_is_rejected_without_mutating_storage() {
    let mut rows = [];
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let mut slots = [];
    let mut lists =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    let calls = Cell::new(0);
    let mut policy = Policy {
        calls: &calls,
        deny: None,
        engineering: false,
    };
    let mut scratch = [];
    let mut results = [];
    let mut limits = CallerMmsDataServiceLimits::default();
    limits.read.data.max_depth += 1;
    assert!(matches!(
        CallerMmsLocalDataServices::new(
            &mut model,
            &mut lists,
            7,
            &mut policy,
            CallerMmsDataServiceBuffers {
                write_scratch: &mut scratch,
                write_results: &mut results
            },
            limits
        ),
        Err(CallerMmsDataServiceError::IncompatibleReadLimits)
    ));
    assert_eq!(calls.get(), 0);
    assert!(model.is_empty());
    assert!(lists.is_empty());
}
struct Policy<'a> {
    engineering: bool,
    calls: &'a Cell<usize>,
    deny: Option<usize>,
}
impl CallerMmsAccessPolicy for Policy<'_> {
    fn authorize_named_list(&mut self, request: CallerMmsNamedListAccess<'_>) -> bool {
        self.calls.set(self.calls.get() + 1);
        request.owner == Some(7) && request.association == 7 && self.deny != Some(usize::MAX)
    }
    fn authorize_batch(&mut self, _: CallerMmsAccessBatch<'_>) -> bool {
        self.calls.set(self.calls.get() + 1);
        true
    }
    fn authorize_member(&mut self, request: CallerMmsAccessRequest<'_>) -> bool {
        self.calls.set(self.calls.get() + 1);
        self.deny != Some(request.index)
    }
}
impl CallerNamedListManagementPolicy for Policy<'_> {
    fn authorize_attributes(&mut self, _: CallerNamedListAttributesAccess<'_>) -> bool {
        self.engineering
    }
    fn authorize_define(&mut self, _: CallerNamedListDefineAccess<'_>) -> bool {
        self.engineering
    }
    fn authorize_delete(&mut self, _: CallerNamedListDeleteAccess<'_>) -> bool {
        self.engineering
    }
    fn authorize_delete_match(&mut self, _: CallerNamedListDeleteMatch<'_>) -> bool {
        self.engineering
    }
}
impl CallerNamedListDirectoryPolicy for Policy<'_> {
    fn authorize_directory(&mut self, _: CallerNamedListDirectoryRequest<'_>) -> bool {
        self.engineering
    }
    fn authorize_directory_entry(&mut self, _: CallerNamedListDirectoryEntryAccess<'_>) -> bool {
        self.engineering
    }
}
impl CallerMmsModelDirectoryPolicy for Policy<'_> {
    fn authorize_variable_attributes(&mut self, _: CallerMmsVariableAttributesAccess<'_>) -> bool {
        self.engineering
    }
    fn authorize_model_directory(&mut self, _: CallerMmsModelDirectoryRequest<'_>) -> bool {
        self.engineering
    }
    fn authorize_model_directory_candidate(
        &mut self,
        _: CallerMmsModelDirectoryCandidate<'_>,
    ) -> bool {
        self.engineering
    }
}
fn fixture(
    deny: Option<usize>,
    test: impl FnOnce(
        &mut CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, Policy<'_>>,
        &Cell<usize>,
    ),
) {
    fixture_with_list(deny, false, test);
}
fn fixture_with_list(
    deny: Option<usize>,
    named: bool,
    test: impl FnOnce(
        &mut CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, Policy<'_>>,
        &Cell<usize>,
    ),
) {
    fixture_with_limits(deny, named, CallerMmsDataServiceLimits::default(), test);
}
fn fixture_with_limits(
    deny: Option<usize>,
    named: bool,
    limits: CallerMmsDataServiceLimits,
    test: impl FnOnce(
        &mut CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, Policy<'_>>,
        &Cell<usize>,
    ),
) {
    fixture_config(deny, named, limits, false, test);
}
fn fixture_config(
    deny: Option<usize>,
    named: bool,
    limits: CallerMmsDataServiceLimits,
    engineering: bool,
    test: impl FnOnce(
        &mut CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, Policy<'_>>,
        &Cell<usize>,
    ),
) {
    fixture_config_writable(deny, named, limits, engineering, true, test);
}
fn fixture_config_writable(
    deny: Option<usize>,
    named: bool,
    limits: CallerMmsDataServiceLimits,
    engineering: bool,
    writable: bool,
    test: impl FnOnce(
        &mut CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, Policy<'_>>,
        &Cell<usize>,
    ),
) {
    let mut bytes = [[0x85, 1, 1, 0x55]; 2];
    let [left, right] = &mut bytes;
    let schema = BorrowedTypeDescription::Integer(16);
    let mut rows = [
        CallerMmsVariable::new(
            NAMES[0],
            CallerMmsValue::attach(
                left,
                3,
                Some(BorrowedType::from_node(&schema)),
                DataLimits::default(),
                TypeLimits::default(),
            )
            .unwrap(),
            writable,
        ),
        CallerMmsVariable::new(
            NAMES[1],
            CallerMmsValue::attach(
                right,
                3,
                Some(BorrowedType::from_node(&schema)),
                DataLimits::default(),
                TypeLimits::default(),
            )
            .unwrap(),
            writable,
        ),
    ];
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let mut definition = [0x55; 128];
    let mut slots = [CallerNamedListSlot::new(&mut definition)];
    let mut lists =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    if named {
        lists
            .define_bound(
                &model,
                BorrowedNamedVariableList {
                    name: ObjectName::AssociationSpecific(b"ds"),
                    variables: BorrowedVariables::from_names(&NAMES),
                },
                Some(7),
                true,
            )
            .unwrap();
    }
    let mut candidates = [[0x55; 32]; 2];
    let mut scratch = candidates
        .each_mut()
        .map(|bytes| CallerMmsWriteBuffer::new(bytes));
    let mut results = [WriteResult::Failure(3); 2];
    let calls = Cell::new(0);
    let mut policy = Policy {
        calls: &calls,
        deny,
        engineering,
    };
    let mut services = CallerMmsLocalDataServices::new(
        &mut model,
        &mut lists,
        7,
        &mut policy,
        CallerMmsDataServiceBuffers {
            write_scratch: &mut scratch,
            write_results: &mut results,
        },
        limits,
    )
    .unwrap();
    test(&mut services, &calls);
}
fn write<'a>(
    names: &'a [ObjectName<'a>],
    values: &'a [BorrowedData<'a>],
) -> BorrowedServerRequest<'a> {
    BorrowedServerRequest {
        invoke_id: 129,
        value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                names,
            )),
            values: BorrowedDataValues::from_slice(values),
        }),
    }
}
#[test]
fn response_capacity_and_late_denial_preserve_complete_model_and_output() {
    fixture(Some(1), |services, calls| {
        let values = [BorrowedData::Integer(7), BorrowedData::Integer(8)];
        let mut output = [0x66; 128];
        assert!(
            services
                .handle_service(write(&NAMES, &values), &mut output[..1])
                .is_err()
        );
        assert_eq!(calls.get(), 0);
        assert_eq!(output, [0x66; 128]);
        assert_eq!(
            services.handle_service(write(&NAMES, &values), &mut output),
            Err(CallerMmsDataServiceError::Model(
                CallerMmsModelError::AccessDenied { index: Some(1) }
            ))
        );
        assert_eq!(calls.get(), 3);
        assert_eq!(output, [0x66; 128]);
        for name in NAMES {
            assert_eq!(
                services.model().get(name).unwrap().value().unwrap(),
                BorrowedData::Integer(1)
            );
        }
    });
}
#[test]
fn invalid_member_precedes_callbacks_and_valid_write_read_share_the_codecs() {
    fixture(None, |services, calls| {
        let values = [BorrowedData::Integer(7), BorrowedData::Integer(8)];
        let missing = [NAMES[0], ObjectName::VmdSpecific(b"missing")];
        let mut output = [0x66; 128];
        assert_eq!(
            services.handle_service(write(&missing, &values), &mut output),
            Err(CallerMmsDataServiceError::Model(
                CallerMmsModelError::UnknownObject(1)
            ))
        );
        assert_eq!(calls.get(), 0);
        assert_eq!(output, [0x66; 128]);
        let length = services
            .handle_service(write(&NAMES, &values), &mut output)
            .unwrap();
        assert_eq!(
            decode_write_response_borrowed(&output[..length])
                .unwrap()
                .1
                .iter()
                .collect::<Vec<_>>(),
            vec![WriteResult::Success; 2]
        );
        let request = BorrowedServerRequest {
            invoke_id: 129,
            value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                specification_with_result: false,
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                    &NAMES,
                )),
            }),
        };
        let length = services.handle_service(request, &mut output).unwrap();
        assert_eq!(
            decode_read_response_borrowed(&output[..length])
                .unwrap()
                .1
                .iter()
                .collect::<Vec<_>>(),
            vec![
                BorrowedAccessResult::Success(values[0]),
                BorrowedAccessResult::Success(values[1])
            ]
        );
        assert_eq!(calls.get(), 6);
    });
}
#[test]
fn management_denial_and_unsupported_service_preserve_definitions_and_output() {
    fixture(None, |services, calls| {
        let definition = BorrowedNamedVariableList {
            name: ObjectName::AssociationSpecific(b"set"),
            variables: BorrowedVariables::from_names(&NAMES),
        };
        let request = BorrowedServerRequest {
            invoke_id: 129,
            value: BorrowedMmsRequest::DefineNamedVariableList(definition),
        };
        let mut output = [0x66; 128];
        assert_eq!(
            services.handle_service(request, &mut output),
            Err(CallerMmsDataServiceError::NamedList(
                CallerNamedListError::AccessDenied { index: None }
            ))
        );
        assert!(services.named_lists().is_empty());
        assert!(matches!(
            services.handle_service(
                BorrowedServerRequest {
                    invoke_id: 129,
                    value: BorrowedMmsRequest::Identify
                },
                &mut output
            ),
            Err(CallerMmsDataServiceError::Unsupported(_))
        ));
        assert_eq!(calls.get(), 0);
        assert_eq!(output, [0x66; 128]);
    });
}

fn journal_record() -> CallerMmsJournalRecord<'static> {
    CallerMmsJournalRecord {
        entry_id: b"write",
        time: &[0, 0, 0, 1],
        time_key: 1,
        tags: &[b"a", b"b"],
    }
}
#[test]
fn logged_service_preflights_wire_reply_and_commits_named_or_explicit_values_with_journal() {
    use openiec61850_mms::journal::*;
    for named in [false, true] {
        fixture_with_list(None, named, |services, calls| {
            let mut journal_bytes = [0x55; 128];
            let mut slots = [CallerJournalRecordSlot::new(&mut journal_bytes)];
            let mut journal = CallerJournalStore::attach(
                ObjectName::VmdSpecific(b"log"),
                &mut slots,
                CallerJournalStoreLimits::default(),
            )
            .unwrap();
            let values = [BorrowedData::Integer(7), BorrowedData::Integer(8)];
            let mut request = write(&NAMES, &values);
            if named {
                request.value = BorrowedMmsRequest::Write(BorrowedWriteRequest {
                    variables: BorrowedVariableAccess::VariableListName(
                        ObjectName::AssociationSpecific(b"ds"),
                    ),
                    values: BorrowedDataValues::from_slice(&values),
                });
            }
            let mut output = [0x66; 128];
            assert!(
                services
                    .handle_service_logged(
                        request,
                        &mut output[..1],
                        &mut journal,
                        journal_record()
                    )
                    .is_err()
            );
            assert_eq!(calls.get(), 0);
            assert_eq!(output, [0x66; 128]);
            assert!(journal.is_empty());
            for name in NAMES {
                assert_eq!(
                    services.model().get(name).unwrap().value().unwrap(),
                    BorrowedData::Integer(1)
                );
            }
            let mut input = [0; 128];
            let BorrowedMmsRequest::Write(encoded_request) = request.value else {
                unreachable!()
            };
            let input_length =
                encode_write_request_into(request.invoke_id, encoded_request, &mut input).unwrap();
            let mut handler = |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
                services.handle_service_logged(request, output, &mut journal, journal_record())
            };
            let mut adapter =
                CallerMmsServiceAdapter::new(&mut handler, ServerServiceLimits::default());
            let length = adapter
                .handle_pdu(&input[..input_length], &mut output)
                .unwrap();
            assert_eq!(
                decode_write_response_borrowed(&output[..length]).unwrap().0,
                129
            );
            assert_eq!(calls.get(), if named { 4 } else { 3 });
            assert_eq!(journal.len(), 1);
            for (index, variable) in journal.entry_at(0).unwrap().variables.iter().enumerate() {
                assert_eq!(variable.value, values[index]);
                assert_eq!(
                    services.model().get(NAMES[index]).unwrap().value().unwrap(),
                    values[index]
                );
            }
            let changed_values = [BorrowedData::Integer(9), BorrowedData::Integer(10)];
            let mut changed = write(&NAMES, &changed_values);
            if named {
                changed.value = BorrowedMmsRequest::Write(BorrowedWriteRequest {
                    variables: BorrowedVariableAccess::VariableListName(
                        ObjectName::AssociationSpecific(b"ds"),
                    ),
                    values: BorrowedDataValues::from_slice(&changed_values),
                });
            }
            output.fill(0x66);
            assert!(
                services
                    .handle_service_logged(changed, &mut output, &mut journal, journal_record())
                    .is_err()
            );
            assert_eq!(output, [0x66; 128]);
            assert_eq!(journal.len(), 1);
            for (index, name) in NAMES.into_iter().enumerate() {
                assert_eq!(
                    services.model().get(name).unwrap().value().unwrap(),
                    values[index]
                );
            }
        });
    }
}
#[test]
fn logged_service_permission_or_journal_refusal_preserves_both_stores_and_reply() {
    use openiec61850_mms::journal::*;
    for named in [false, true] {
        for deny in [None, Some(1), Some(usize::MAX)] {
            fixture_with_list(deny, named, |services, _| {
                let mut journal_bytes = [0x55; 2];
                let mut slots = [CallerJournalRecordSlot::new(&mut journal_bytes)];
                let mut journal = CallerJournalStore::attach(
                    ObjectName::VmdSpecific(b"log"),
                    &mut slots,
                    CallerJournalStoreLimits::default(),
                )
                .unwrap();
                let values = [BorrowedData::Integer(7), BorrowedData::Integer(8)];
                let mut request = write(&NAMES, &values);
                if named {
                    request.value = BorrowedMmsRequest::Write(BorrowedWriteRequest {
                        variables: BorrowedVariableAccess::VariableListName(
                            ObjectName::AssociationSpecific(b"ds"),
                        ),
                        values: BorrowedDataValues::from_slice(&values),
                    });
                }
                let mut output = [0x66; 128];
                assert!(
                    services
                        .handle_service_logged(request, &mut output, &mut journal, journal_record())
                        .is_err()
                );
                assert_eq!(output, [0x66; 128]);
                assert!(journal.is_empty());
                for name in NAMES {
                    assert_eq!(
                        services.model().get(name).unwrap().value().unwrap(),
                        BorrowedData::Integer(1)
                    );
                }
                let _ = journal.into_slots();
                assert_eq!(journal_bytes, [0x55; 2]);
            });
        }
    }
}

#[derive(Default)]
struct JournalPolicy {
    pages: usize,
    entries: usize,
    deny_entry: bool,
}
impl openiec61850_mms::journal::CallerJournalAccessPolicy for JournalPolicy {
    fn authorize_read(
        &mut self,
        _: openiec61850_mms::journal::CallerJournalReadAccess<'_>,
    ) -> bool {
        self.pages += 1;
        true
    }
    fn authorize_entry(
        &mut self,
        _: openiec61850_mms::journal::CallerJournalEntryAccess<'_>,
    ) -> bool {
        self.entries += 1;
        !self.deny_entry
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Complete caller Write-to-journal pagination retains independent typed input/output/cursor buffers and explicit profile checks"
)]
fn journal_enabled_runtime_reads_logged_writes_with_paired_paging_profile() {
    use openiec61850_mms::journal::*;
    for encoding in [
        JournalVariableEncoding::Untagged,
        JournalVariableEncoding::ContextTagged,
    ] {
        let journal_limits = JournalLimits {
            encoding,
            ..Default::default()
        };
        fixture_with_limits(
            None,
            false,
            CallerMmsDataServiceLimits {
                journal: journal_limits,
                ..Default::default()
            },
            |services, calls| {
                assert_eq!(services.service_limits().services.journal, journal_limits);
                let name = ObjectName::VmdSpecific(b"log");
                let mut bytes = [[0; 128]; 2];
                let mut slots = bytes
                    .each_mut()
                    .map(|bytes| CallerJournalRecordSlot::new(bytes));
                let mut journal = CallerJournalStore::attach(
                    name,
                    &mut slots,
                    CallerJournalStoreLimits {
                        entries: JournalLimits {
                            encoding,
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                )
                .unwrap();
                let mut policy = JournalPolicy::default();
                let mut output = [0x66; 256];
                let values = [BorrowedData::Integer(7), BorrowedData::Integer(8)];
                let request = write(&NAMES, &values);
                assert_eq!(
                    services.handle_service_with_journal(
                        request,
                        &mut output,
                        &mut journal,
                        None,
                        &mut policy,
                        |_| None
                    ),
                    Err(CallerMmsDataServiceError::MissingJournalRecord)
                );
                assert_eq!(calls.get(), 0);
                assert!(journal.is_empty());
                assert_eq!(output, [0x66; 256]);
                for (id, time_key) in [(b"one".as_slice(), 1), (b"two".as_slice(), 2)] {
                    let record = CallerMmsJournalRecord {
                        entry_id: id,
                        time_key,
                        ..journal_record()
                    };
                    services
                        .handle_service_with_journal(
                            request,
                            &mut output,
                            &mut journal,
                            Some(record),
                            &mut policy,
                            |_| None,
                        )
                        .unwrap();
                }
                assert_eq!((policy.pages, policy.entries), (0, 0));
                let query = BorrowedJournalQuery {
                    name,
                    start: None,
                    stop: None,
                    variables: BorrowedJournalFilters::from_slice(&[]),
                    after: None,
                };
                let mut input = [0; 256];
                let length =
                    encode_read_journal_into(128, query, journal_limits, &mut input).unwrap();
                let paired = services.service_limits();
                let mut first = [0; 256];
                let single_entry_capacity = journal
                    .encode_read_response_into(
                        128,
                        query,
                        |_| None,
                        JournalLimits {
                            max_entries: 1,
                            ..journal_limits
                        },
                        &mut first,
                    )
                    .unwrap();
                first.fill(0x66);
                let used = {
                    let mut handler = |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
                        services.handle_service_with_journal(
                            request,
                            output,
                            &mut journal,
                            None,
                            &mut policy,
                            |_| None,
                        )
                    };
                    CallerMmsServiceAdapter::new(&mut handler, paired)
                        .handle_pdu(&input[..length], &mut first[..single_entry_capacity])
                        .unwrap()
                };
                assert_eq!(used, single_entry_capacity);
                assert!(first[used..].iter().all(|&byte| byte == 0x66));
                let (id, page) =
                    decode_read_journal_borrowed(&first[..used], journal_limits).unwrap();
                assert_eq!(id, 128);
                assert!(page.more_follows);
                assert_eq!(page.entries.len(), 1);
                let entry = page.entries.iter().next().unwrap();
                assert_eq!(entry.cursor.entry_id, b"one");
                assert_eq!(
                    entry
                        .variables
                        .iter()
                        .map(|variable| variable.value)
                        .collect::<Vec<_>>(),
                    values
                );
                let next = BorrowedServerRequest {
                    invoke_id: 129,
                    value: BorrowedMmsRequest::ReadJournal {
                        query: BorrowedJournalQuery {
                            after: Some(entry.cursor),
                            ..query
                        },
                        limits: journal_limits,
                    },
                };
                let used = services
                    .handle_service_with_journal(
                        next,
                        &mut output,
                        &mut journal,
                        None,
                        &mut policy,
                        |_| None,
                    )
                    .unwrap();
                let (id, page) =
                    decode_read_journal_borrowed(&output[..used], journal_limits).unwrap();
                assert_eq!(id, 129);
                assert!(!page.more_follows);
                assert_eq!(page.entries.iter().next().unwrap().cursor.entry_id, b"two");
                assert_eq!((policy.pages, policy.entries), (2, 2));
                assert_eq!(journal.len(), 2);
            },
        );
    }
}
#[test]
fn protected_journal_read_refuses_short_output_wrong_name_and_late_entry_denial_atomically() {
    use openiec61850_mms::journal::*;
    fixture(None, |services, _| {
        let name = ObjectName::VmdSpecific(b"log");
        let mut bytes = [0x55; 128];
        let mut slots = [CallerJournalRecordSlot::new(&mut bytes)];
        let mut journal =
            CallerJournalStore::attach(name, &mut slots, CallerJournalStoreLimits::default())
                .unwrap();
        let values = [BorrowedData::Integer(7), BorrowedData::Integer(8)];
        let mut policy = JournalPolicy::default();
        let mut output = [0x66; 256];
        services
            .handle_service_with_journal(
                write(&NAMES, &values),
                &mut output,
                &mut journal,
                Some(journal_record()),
                &mut policy,
                |_| None,
            )
            .unwrap();
        let retained_bytes = journal.retained_bytes();
        let query = BorrowedJournalQuery {
            name,
            start: None,
            stop: None,
            variables: BorrowedJournalFilters::from_slice(&[]),
            after: None,
        };
        let request = journal_read(query);
        output.fill(0x66);
        assert!(
            services
                .handle_service_with_journal(
                    request,
                    &mut output[..0],
                    &mut journal,
                    None,
                    &mut policy,
                    |_| None
                )
                .is_err()
        );
        assert_eq!((policy.pages, policy.entries), (0, 0));
        let wrong = journal_read(BorrowedJournalQuery {
            name: ObjectName::VmdSpecific(b"private"),
            ..query
        });
        assert!(
            services
                .handle_service_with_journal(
                    wrong,
                    &mut output,
                    &mut journal,
                    None,
                    &mut policy,
                    |_| None
                )
                .is_err()
        );
        assert_eq!((policy.pages, policy.entries), (0, 0));
        assert_eq!(
            services.handle_service_with_journal(
                request,
                &mut output,
                &mut journal,
                None,
                &mut CallerJournalDenyAll,
                |_| None
            ),
            Err(CallerMmsDataServiceError::Journal(
                CallerJournalAccessError::AccessDenied { index: None }
            ))
        );
        policy.deny_entry = true;
        assert_eq!(
            services.handle_service_with_journal(
                request,
                &mut output,
                &mut journal,
                None,
                &mut policy,
                |_| None
            ),
            Err(CallerMmsDataServiceError::Journal(
                CallerJournalAccessError::AccessDenied { index: Some(0) }
            ))
        );
        assert_eq!(output, [0x66; 256]);
        assert_eq!((policy.pages, policy.entries), (1, 1));
        assert_eq!(journal.retained_bytes(), retained_bytes);
        assert_eq!(journal.len(), 1);
        for (index, name) in NAMES.into_iter().enumerate() {
            assert_eq!(
                services.model().get(name).unwrap().value().unwrap(),
                values[index]
            );
        }
    });
}

fn journal_read(
    query: openiec61850_mms::journal::BorrowedJournalQuery<'_>,
) -> BorrowedServerRequest<'_> {
    BorrowedServerRequest {
        invoke_id: 128,
        value: BorrowedMmsRequest::ReadJournal {
            query,
            limits: openiec61850_mms::journal::JournalLimits::default(),
        },
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One retained runtime exercises complete discovery/Define/named Write/journal/attributes/Delete lifecycle with shared policies and workspace"
)]
fn composed_discovery_journal_runtime_routes_one_complete_named_set_lifecycle() {
    use openiec61850_mms::{journal::*, services::*};
    fixture_config(
        None,
        false,
        CallerMmsDataServiceLimits::default(),
        true,
        |services, _| {
            let name = ObjectName::AssociationSpecific(b"ds");
            let mut workspace = [0; 2];
            let mut journal_bytes = [0; 128];
            let mut slots = [CallerJournalRecordSlot::new(&mut journal_bytes)];
            let mut journal = CallerJournalStore::attach(
                ObjectName::VmdSpecific(b"log"),
                &mut slots,
                CallerJournalStoreLimits::default(),
            )
            .unwrap();
            let mut read_policy = JournalPolicy::default();
            let metadata = Cell::new(0);
            let produce = Cell::new(false);
            let mut runtime = services.with_discovery_journal(
                &mut workspace,
                CallerMmsDirectoryLimits::default(),
                &mut journal,
                &mut read_policy,
                |_| None,
                |request| {
                    assert!(matches!(request.value, BorrowedMmsRequest::Write(_)));
                    metadata.set(metadata.get() + 1);
                    produce.get().then(journal_record)
                },
            );
            let values = [BorrowedData::Integer(7), BorrowedData::Integer(8)];
            let write_request = write(&NAMES, &values);
            let mut output = [0x66; 256];
            assert!(
                runtime
                    .handle_service(write_request, &mut output[..0])
                    .is_err()
            );
            assert_eq!(metadata.get(), 0);
            assert_eq!(output, [0x66; 256]);
            let request = BorrowedServerRequest {
                invoke_id: 128,
                value: BorrowedMmsRequest::GetNameList(GetNameListRequest {
                    object_class: ObjectClass::NamedVariable,
                    object_scope: ObjectScope::VmdSpecific,
                    continue_after: None,
                }),
            };
            let used = runtime.handle_service(request, &mut output).unwrap();
            let (id, page) = decode_get_name_list_response_borrowed_with_limits(
                &output[..used],
                NameListLimits::default(),
            )
            .unwrap();
            assert_eq!(id, 128);
            assert_eq!(page.identifiers.len(), 2);
            let request = BorrowedServerRequest {
                invoke_id: 129,
                value: BorrowedMmsRequest::GetVariableAccessAttributes {
                    name: NAMES[0],
                    limits: TypeLimits::default(),
                },
            };
            let used = runtime.handle_service(request, &mut output).unwrap();
            assert_eq!(
                openiec61850_mms::variable_access::type_description::decode_response_borrowed(
                    &output[..used],
                    TypeLimits::default()
                )
                .unwrap()
                .0,
                129
            );
            let request = BorrowedServerRequest {
                invoke_id: 130,
                value: BorrowedMmsRequest::DefineNamedVariableList(BorrowedNamedVariableList {
                    name,
                    variables: BorrowedVariables::from_names(&NAMES),
                }),
            };
            runtime.handle_service(request, &mut output).unwrap();
            let directory = BorrowedServerRequest {
                invoke_id: 131,
                value: BorrowedMmsRequest::GetNameList(GetNameListRequest {
                    object_class: ObjectClass::NamedVariableList,
                    object_scope: ObjectScope::AssociationSpecific,
                    continue_after: None,
                }),
            };
            let used = runtime.handle_service(directory, &mut output).unwrap();
            let (_, page) = decode_get_name_list_response_borrowed_with_limits(
                &output[..used],
                NameListLimits::default(),
            )
            .unwrap();
            assert_eq!(page.identifiers.iter().next(), Some(b"ds".as_slice()));
            let request = BorrowedServerRequest {
                invoke_id: 132,
                value: BorrowedMmsRequest::GetNamedVariableListAttributes(name),
            };
            let used = runtime.handle_service(request, &mut output).unwrap();
            assert_eq!(
                decode_get_named_variable_list_attributes_response_borrowed(
                    &output[..used],
                    VariableAccessLimits::default()
                )
                .unwrap()
                .1
                .variables
                .len(),
                2
            );
            let write_request = BorrowedWriteRequest {
                variables: BorrowedVariableAccess::VariableListName(name),
                values: BorrowedDataValues::from_slice(&values),
            };
            let mut input = [0; 256];
            let length = encode_write_request_into(133, write_request, &mut input).unwrap();
            output.fill(0x66);
            assert!(
                runtime
                    .adapter()
                    .handle_pdu(&input[..length], &mut output)
                    .is_err()
            );
            assert_eq!(output, [0x66; 256]);
            assert_eq!(metadata.get(), 1);
            let read = BorrowedServerRequest {
                invoke_id: 136,
                value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                    specification_with_result: false,
                    variables: BorrowedVariableAccess::VariableListName(name),
                }),
            };
            let used = runtime.handle_service(read, &mut output).unwrap();
            assert!(
                decode_read_response_borrowed(&output[..used])
                    .unwrap()
                    .1
                    .iter()
                    .all(|value| value == BorrowedAccessResult::Success(BorrowedData::Integer(1)))
            );
            produce.set(true);
            let used = runtime
                .adapter()
                .handle_pdu(&input[..length], &mut output)
                .unwrap();
            assert_eq!(
                decode_write_response_borrowed(&output[..used]).unwrap().0,
                133
            );
            assert_eq!(metadata.get(), 2);
            let query = BorrowedJournalQuery {
                name: ObjectName::VmdSpecific(b"log"),
                start: None,
                stop: None,
                variables: BorrowedJournalFilters::from_slice(&[]),
                after: None,
            };
            let length =
                encode_read_journal_into(134, query, JournalLimits::default(), &mut input).unwrap();
            let used = runtime
                .adapter()
                .handle_pdu(&input[..length], &mut output)
                .unwrap();
            let (id, page) =
                decode_read_journal_borrowed(&output[..used], JournalLimits::default()).unwrap();
            assert_eq!(id, 134);
            assert_eq!(
                page.entries
                    .iter()
                    .next()
                    .unwrap()
                    .variables
                    .iter()
                    .map(|variable| variable.value)
                    .collect::<Vec<_>>(),
                values
            );
            let deleted_names = [name];
            let request = BorrowedServerRequest {
                invoke_id: 135,
                value: BorrowedMmsRequest::DeleteNamedVariableList(
                    BorrowedDeleteNamedVariableListRequest {
                        scope: DeleteScope::Specific,
                        names: BorrowedObjectNames::from_slice(&deleted_names),
                        domain: None,
                    },
                ),
            };
            runtime.handle_service(request, &mut output).unwrap();
            let used = runtime.handle_service(directory, &mut output).unwrap();
            assert_eq!(
                decode_get_name_list_response_borrowed_with_limits(
                    &output[..used],
                    NameListLimits::default()
                )
                .unwrap()
                .1
                .identifiers
                .len(),
                0
            );
            assert_eq!(metadata.get(), 2);
            drop(runtime);
            assert_eq!(journal.len(), 1);
            assert_eq!((read_policy.pages, read_policy.entries), (1, 1));
            assert!(services.named_lists().is_empty());
            for (index, name) in NAMES.into_iter().enumerate() {
                assert_eq!(
                    services.model().get(name).unwrap().value().unwrap(),
                    values[index]
                );
            }
        },
    );
}

#[test]
fn local_process_update_is_seen_by_original_read_and_preserves_peer_policy() {
    fixture(Some(0), |services, calls| {
        services
            .update_process_atomic(&[CallerMmsWrite {
                name: NAMES[0],
                value: BorrowedData::Integer(42),
            }])
            .unwrap();
        assert_eq!(calls.get(), 0);
        assert_eq!(
            services.model().get(NAMES[0]).unwrap().value().unwrap(),
            BorrowedData::Integer(42)
        );
        let mut output = [0x66; 128];
        let request = BorrowedServerRequest {
            invoke_id: 3,
            value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                specification_with_result: false,
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                    &NAMES,
                )),
            }),
        };
        assert!(matches!(
            services.handle_service(request, &mut output),
            Err(CallerMmsDataServiceError::Model(
                CallerMmsModelError::AccessDenied { index: Some(0) }
            ))
        ));
        assert_eq!(output, [0x66; 128]);
        assert_eq!(
            services.model().get(NAMES[0]).unwrap().value().unwrap(),
            BorrowedData::Integer(42)
        );
    });
    fixture(None, |services, _| {
        services
            .update_process_atomic(&[CallerMmsWrite {
                name: NAMES[0],
                value: BorrowedData::Integer(42),
            }])
            .unwrap();
        let mut output = [0; 128];
        let request = BorrowedServerRequest {
            invoke_id: 3,
            value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                specification_with_result: false,
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                    &NAMES,
                )),
            }),
        };
        let used = services.handle_service(request, &mut output).unwrap();
        let (id, response) = decode_read_response_borrowed(&output[..used]).unwrap();
        assert_eq!(id, 3);
        assert_eq!(
            response.iter().next().unwrap(),
            BorrowedAccessResult::Success(BorrowedData::Integer(42))
        );
    });
}

#[test]
fn physical_update_keeps_read_only_inputs_protected_on_mms_write() {
    fixture_config_writable(
        None,
        false,
        CallerMmsDataServiceLimits::default(),
        false,
        false,
        |services, calls| {
            services
                .update_process_atomic(&[CallerMmsWrite {
                    name: NAMES[0],
                    value: BorrowedData::Integer(42),
                }])
                .unwrap();
            assert_eq!(calls.get(), 0);
            let values = [BorrowedData::Integer(9); 2];
            let mut output = [0x66; 128];
            assert!(
                services
                    .handle_service(write(&NAMES, &values), &mut output)
                    .is_err()
            );
            assert_eq!(output, [0x66; 128]);
            assert_eq!(
                services.model().get(NAMES[0]).unwrap().value().unwrap(),
                BorrowedData::Integer(42)
            );
            assert_eq!(services.model().writable(NAMES[0]), Some(false));
        },
    );
}
