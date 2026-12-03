//! Fresh service startup in the common no-default-features runtime.
#![allow(
    clippy::too_many_lines,
    reason = "Keep complete caller-memory setup and service admission scenarios together"
)]
use openiec61850_mms::{
    BitString,
    caller_ied::{rcb::*, report::ReportClass},
    data::*,
    journal::*,
    runner::BorrowedMmsRequest,
    server::*,
    variable_access::{type_description::*, *},
};
const INPUT: ObjectName<'static> = ObjectName::DomainSpecific {
    domain_id: b"LD",
    item_id: b"LLN0$ST$Mod$stVal",
};
const SET: ObjectName<'static> = ObjectName::DomainSpecific {
    domain_id: b"LD",
    item_id: b"LLN0$values",
};
const REFERENCE: &str = "LD/LLN0$ST$Mod$stVal";
#[test]
fn journal_table_refusal_recovers_original_slots_for_retry() {
    let mut seeds = [
        CallerMmsJournalSeed {
            name: ObjectName::VmdSpecific(b"first"),
            variable: "EntryData",
        },
        CallerMmsJournalSeed {
            name: ObjectName::VmdSpecific(b"second"),
            variable: "EntryData",
        },
    ];
    let mut first = [0x55; 256];
    let mut second = [0x66; 256];
    let mut a = [CallerJournalRecordSlot::new(&mut first)];
    let mut b = [CallerJournalRecordSlot::new(&mut second)];
    let a_ptr = a.as_ptr();
    let b_ptr = b.as_ptr();
    let mut limits = [CallerJournalStoreLimits::default(); 2];
    limits[1].entries.max_text = 1;
    let failure = install_caller_journals(&seeds, [&mut a, &mut b], limits).unwrap_err();
    assert_eq!(failure.index, 1);
    assert_eq!(failure.slots[0].as_ptr(), a_ptr);
    assert_eq!(failure.slots[1].as_ptr(), b_ptr);
    assert!(
        failure
            .slots
            .iter()
            .all(|slots| slots[0].encoded().is_empty())
    );
    limits[1] = CallerJournalStoreLimits::default();
    seeds[1].name = seeds[0].name;
    let failure = install_caller_journals(&seeds, failure.slots, limits).unwrap_err();
    assert_eq!(failure.index, 1);
    seeds[1].name = ObjectName::VmdSpecific(b"second");
    let journals = install_caller_journals(&seeds, failure.slots, limits).unwrap();
    assert!(journals.iter().all(CallerJournalStore::is_empty));
    let [(bytes, used)] = a.map(CallerJournalRecordSlot::into_storage);
    assert_eq!(used, 0);
    assert_eq!(bytes, &[0x55; 256]);
    let [(bytes, used)] = b.map(CallerJournalRecordSlot::into_storage);
    assert_eq!(used, 0);
    assert_eq!(bytes, &[0x66; 256]);
    assert!(
        install_caller_journals::<0>(&[], [], [])
            .unwrap()
            .is_empty()
    );
}
#[test]
fn fresh_journal_table_refuses_late_history_without_clearing_it() {
    let seeds = [
        CallerMmsJournalSeed {
            name: ObjectName::VmdSpecific(b"a"),
            variable: "EntryData",
        },
        CallerMmsJournalSeed {
            name: ObjectName::VmdSpecific(b"b"),
            variable: "EntryData",
        },
    ];
    let mut bytes = [[0x55; 256]; 2];
    let [first, second] = &mut bytes;
    let mut a = [CallerJournalRecordSlot::new(first)];
    let mut b = [CallerJournalRecordSlot::new(second)];
    {
        let mut original = seeds[1]
            .install(&mut b, CallerJournalStoreLimits::default())
            .unwrap();
        original
            .append(
                BorrowedJournalDataEntry {
                    entry_id: b"retained",
                    time: &[0, 0, 0, 1],
                    variables: BorrowedJournalEncodedVariables::from_slice(&[(
                        b"EntryData",
                        &[0x83, 1, 0xff],
                    )]),
                },
                1,
            )
            .unwrap();
    }
    let mut snapshot = [0; 256];
    let length = b[0].encoded().len();
    snapshot[..length].copy_from_slice(b[0].encoded());
    let failure = install_caller_journals(
        &seeds,
        [&mut a, &mut b],
        [CallerJournalStoreLimits::default(); 2],
    )
    .unwrap_err();
    assert_eq!(failure.index, 1);
    assert_eq!(failure.slots[0][0].encoded(), []);
    assert_eq!(failure.slots[1][0].encoded(), &snapshot[..length]);
    let [_, retained] = failure.slots;
    let restored =
        CallerJournalStore::attach(seeds[1].name, retained, CallerJournalStoreLimits::default())
            .unwrap();
    assert_eq!(restored.len(), 1);
    assert_eq!(restored.entry_at(0).unwrap().cursor.entry_id, b"retained");
}
#[test]
fn empty_static_startup_needs_no_registry_transaction_or_scratch() {
    let mut rows = [];
    let model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let mut slots = [];
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    assert_eq!(
        install_caller_data_sets::<0>(
            &[],
            &model,
            &mut registry,
            VariableAccessLimits::default(),
            TypeLimits::default(),
            CallerMmsReadLimits::default(),
            0,
            &mut [],
            &mut [],
        )
        .unwrap(),
        0
    );
    assert!(registry.is_empty());
    assert_eq!(registry.binding_namespace(), None);
}
const ITEMS: [&[u8]; 10] = [
    b"LLN0$ST$Mod$stVal",
    b"LLN0$LG$logger$LogEna",
    b"LLN0$LG$logger$LogRef",
    b"LLN0$LG$logger$DatSet",
    b"LLN0$LG$logger$TrgOps",
    b"LLN0$LG$logger$IntgPd",
    b"LLN0$LG$logger$OldEntr",
    b"LLN0$LG$logger$NewEntr",
    b"LLN0$LG$logger$OldEntrTm",
    b"LLN0$LG$logger$NewEntrTm",
];
fn fixture(
    writable: bool,
    test: impl FnOnce(
        &mut CallerMmsModel<'_, '_, '_, '_>,
        &mut CallerNamedListRegistry<'_, '_>,
        CallerMmsDataSetSeed<'_>,
    ),
) {
    let mut values = [[0; 256]; 10];
    let mut schemas = [[0; 64]; 10];
    let mut lengths = [0; 10];
    let mut type_lengths = [0; 10];
    for i in 0..10 {
        let value = match i {
            0 | 1 => BorrowedData::Boolean(false),
            2 => BorrowedData::VisibleString(b"LD/LLN0$events"),
            3 => BorrowedData::VisibleString(b"LD/LLN0$values"),
            4 => BorrowedData::BitString(BitString {
                unused_bits: 2,
                bytes: &[0x48],
            }),
            5 => BorrowedData::Unsigned(100),
            6 | 7 => BorrowedData::OctetString(&[0; 8]),
            _ => BorrowedData::BinaryTime(&[0; 6]),
        };
        lengths[i] =
            encode_data_into_with_limits(value, DataLimits::default(), &mut values[i]).unwrap();
        let schema = match i {
            0 | 1 => BorrowedTypeDescription::Boolean,
            2 | 3 => BorrowedTypeDescription::VisibleString(-129),
            4 => BorrowedTypeDescription::BitString(6),
            5 => BorrowedTypeDescription::Unsigned(32),
            6 | 7 => BorrowedTypeDescription::OctetString(8),
            _ => BorrowedTypeDescription::BinaryTime(true),
        };
        type_lengths[i] = encode_type_into(
            BorrowedType::from_node(&schema),
            TypeLimits::default(),
            &mut schemas[i],
        )
        .unwrap();
    }
    let seeds = core::array::from_fn::<_, 10, _>(|i| CallerMmsVariableSeed {
        name: ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: ITEMS[i],
        },
        encoded_value: &values[i][..lengths[i]],
        encoded_type: &schemas[i][..type_lengths[i]],
        writable: writable && i == 1,
    });
    let mut memory = [[0xa5; 256]; 10];
    let mut rows = initialize_caller_model(
        &seeds,
        memory.each_mut().map(<[u8; 256]>::as_mut_slice),
        CallerMmsInitializationLimits::default(),
    )
    .unwrap();
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let mut definition = [0; 256];
    let length = encode_define_named_variable_list_request_into(
        0,
        BorrowedNamedVariableList {
            name: SET,
            variables: BorrowedVariables::from_names(&[INPUT]),
        },
        VariableAccessLimits::default(),
        &mut definition,
    )
    .unwrap();
    let types = [&schemas[0][..type_lengths[0]]];
    let seed = CallerMmsDataSetSeed {
        encoded_definition: &definition[..length],
        encoded_types: &types,
    };
    let mut list_memory = [0; 256];
    let mut slots = [CallerNamedListSlot::new(&mut list_memory)];
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    registry.enable_bindings(77).unwrap();
    let mut scratch = [0; 256];
    let mut staging = [CallerNamedListUpdateSlot::new(&mut scratch)];
    install_caller_data_sets(
        &[seed],
        &model,
        &mut registry,
        VariableAccessLimits::default(),
        TypeLimits::default(),
        CallerMmsReadLimits::default(),
        1,
        &mut staging,
        &mut [None],
    )
    .unwrap();
    test(&mut model, &mut registry, seed);
}
fn report(class: ReportClass, data_set: CallerMmsDataSetSeed<'_>) -> CallerMmsReportSeed<'_> {
    CallerMmsReportSeed {
        domain: "LD",
        logical_node: "LLN0",
        name: "report",
        class,
        report_id: "report-id",
        data_set_reference: "LD/LLN0$values",
        data_set,
        references: &[REFERENCE],
        configuration_revision: 11,
        buffer_time: 17,
        integrity_period: 100,
        trigger_bits: 0x4c,
        options: [0x50, 0],
    }
}
struct Permit;
#[test]
fn report_table_recovers_every_buffer_on_late_refusal_and_retries() {
    fixture(false, |model, lists, data_set| {
        for mode in 0..4 {
            let mut seeds = [
                report(ReportClass::Unbuffered, data_set),
                report(ReportClass::Buffered, data_set),
            ];
            match mode {
                0 => seeds[1].class = ReportClass::Unbuffered,
                1 => seeds[1].trigger_bits = 0xff,
                2 => seeds[1].options = [0xff, 0xff],
                _ => seeds[1].buffer_time = 18,
            }
            let mut first = [0x55; 256];
            let mut last = [0x66; 256];
            let mut first_slots = [CallerMmsReportChangeSlot::new(Some(REFERENCE), &mut first)];
            let mut last_slots = [CallerMmsReportChangeSlot::new(Some(REFERENCE), &mut last)];
            let buffers = [
                CallerMmsReportChangeBuffer::attach(&mut first_slots, 17, DataLimits::default(), 1)
                    .unwrap(),
                CallerMmsReportChangeBuffer::attach(&mut last_slots, 17, DataLimits::default(), 1)
                    .unwrap(),
            ];
            let failure = install_caller_reports(
                &seeds,
                model,
                lists,
                buffers,
                CallerMmsProducerStartupLimits::default(),
            )
            .unwrap_err();
            assert_eq!(failure.index, 1);
            assert!(
                failure
                    .buffers
                    .iter()
                    .all(|b| b.pending_count() == 0 && b.ready_at().is_none())
            );
            assert_eq!(failure.buffers[0].member_reference(0), Some(REFERENCE));
            assert_eq!(failure.buffers[1].buffer_time(), 17);
            seeds[1] = report(ReportClass::Buffered, data_set);
            let installed = install_caller_reports(
                &seeds,
                model,
                lists,
                failure.buffers,
                CallerMmsProducerStartupLimits::default(),
            )
            .unwrap();
            assert_eq!(
                installed[0].runtime.clock().config().class,
                ReportClass::Unbuffered
            );
            assert_eq!(
                installed[1].runtime.clock().config().class,
                ReportClass::Buffered
            );
            assert!(
                installed
                    .iter()
                    .all(|r| r.runtime.owner().is_none() && !r.runtime.clock().is_enabled())
            );
            assert_eq!(first, [0x55; 256]);
            assert_eq!(last, [0x66; 256]);
        }
        let installed = install_caller_reports::<0>(
            &[],
            model,
            lists,
            [],
            CallerMmsProducerStartupLimits::default(),
        )
        .unwrap();
        assert!(installed.is_empty());
    });
}
impl CallerMmsRcbAccessPolicy for Permit {
    fn authorize_batch(&mut self, _: CallerMmsRcbServiceContext, _: bool, _: usize) -> bool {
        true
    }
    fn authorize_attribute(
        &mut self,
        _: CallerMmsRcbServiceContext,
        _: usize,
        _: CallerRcbAttribute,
        _: Option<BorrowedData<'_>>,
    ) -> bool {
        true
    }
}
impl CallerMmsLcbAccessPolicy for Permit {
    fn authorize_batch(&mut self, _: CallerMmsLcbServiceContext, _: bool, _: usize) -> bool {
        true
    }
    fn authorize_attribute(
        &mut self,
        _: CallerMmsLcbServiceContext,
        _: usize,
        _: CallerMmsLcbAttribute,
        _: Option<BorrowedData<'_>>,
    ) -> bool {
        true
    }
}
#[test]
fn reports_use_original_scalar_services_and_class_lifecycles() {
    fixture(false, |model, lists, data_set| {
        for class in [ReportClass::Unbuffered, ReportClass::Buffered] {
            let seed = report(class, data_set);
            let mut bytes = [0x55; 256];
            let mut slots = [CallerMmsReportChangeSlot::new(Some(REFERENCE), &mut bytes)];
            let changes =
                CallerMmsReportChangeBuffer::attach(&mut slots, 17, DataLimits::default(), 1)
                    .unwrap();
            let mut installed = seed
                .install(
                    model,
                    lists,
                    changes,
                    CallerMmsProducerStartupLimits::default(),
                )
                .unwrap();
            assert_eq!(installed.identity, lists.identity(SET, 0).unwrap());
            assert_eq!(installed.runtime.owner(), None);
            assert_eq!(installed.runtime.clock().sequence(), 0);
            assert!(!installed.runtime.clock().is_enabled());
            let owner = CallerMmsReportAssociation {
                id: 7,
                generation: 1,
            };
            let mut attributes = [CallerRcbAttribute::Unbuffered(UrcbAttribute::ReportId); 2];
            let mut commands = [CallerMmsReportCommand::Reserve(false); 2];
            let mut results = [WriteResult::Success; 2];
            let mut policy = Permit;
            let mut endpoint = CallerMmsRcbService::new(
                &mut installed.runtime,
                installed.binding,
                CallerMmsRcbServiceContext {
                    association: owner,
                    now: 0,
                },
                CallerMmsRcbServiceWorkspace {
                    attributes: &mut attributes,
                    commands: &mut commands,
                    results: &mut results,
                },
                &mut policy,
                ServerServiceLimits::default(),
            )
            .unwrap();
            let mut item = [0; 128];
            let name = installed
                .binding
                .reference
                .attribute_into(
                    if class == ReportClass::Unbuffered {
                        CallerRcbAttribute::Unbuffered(UrcbAttribute::ReportId)
                    } else {
                        CallerRcbAttribute::Buffered(BrcbAttribute::Common(UrcbAttribute::ReportId))
                    },
                    128,
                    &mut item,
                )
                .unwrap();
            let mut output = [0; 1024];
            let used = endpoint
                .handle_service(
                    BorrowedServerRequest {
                        invoke_id: 1,
                        value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                            specification_with_result: false,
                            variables: BorrowedVariableAccess::ListOfVariables(
                                BorrowedVariables::from_names(&[name]),
                            ),
                        }),
                    },
                    &mut output,
                )
                .unwrap();
            assert_eq!(
                decode_read_response_borrowed(&output[..used])
                    .unwrap()
                    .1
                    .iter()
                    .next(),
                Some(BorrowedAccessResult::Success(BorrowedData::VisibleString(
                    b"report-id"
                )))
            );
            installed.runtime.reserve(owner).unwrap();
            installed.runtime.enable(owner, 0).unwrap();
            installed
                .runtime
                .request_general_interrogation(owner, 0)
                .unwrap();
            assert!(installed.runtime.clock().is_enabled());
        }
    });
}
fn log(data_set: CallerMmsDataSetSeed<'_>) -> CallerMmsLogSeed<'_> {
    CallerMmsLogSeed {
        binding: CallerMmsLcbBinding {
            domain: "LD",
            logical_node: "LLN0",
            name: "logger",
            data_set: "LD/LLN0$values",
            log_reference: "LD/LLN0$events",
        },
        data_set,
        integrity_period: 100,
        trigger_bits: 0x48,
        metadata: CallerMmsLcbMetadata {
            maximum_entry_id: 8,
            includes_date: true,
        },
    }
}
#[test]
fn log_table_resolves_exact_journals_and_refuses_ambiguity_or_late_failure() {
    fixture(false, |model, lists, data_set| {
        let seed = log(data_set);
        assert_eq!(
            install_caller_logs(
                &[seed],
                model,
                lists,
                &[],
                CallerMmsProducerStartupLimits::default()
            )
            .err()
            .unwrap()
            .index,
            0
        );
        for ambiguous in [false, true] {
            let mut bytes = [[0x77; 512]; 2];
            let [first, last] = bytes.each_mut();
            let mut first_slots = [CallerJournalRecordSlot::new(first)];
            let mut last_slots = [CallerJournalRecordSlot::new(last)];
            let make_seed = |item| CallerMmsJournalSeed {
                name: ObjectName::DomainSpecific {
                    domain_id: b"LD",
                    item_id: item,
                },
                variable: "EntryData",
            };
            let journals = [
                make_seed(if ambiguous {
                    b"LLN0$events".as_slice()
                } else {
                    b"LLN0$unrelated".as_slice()
                })
                .install(&mut first_slots, CallerJournalStoreLimits::default())
                .unwrap(),
                make_seed(b"LLN0$events")
                    .install(&mut last_slots, CallerJournalStoreLimits::default())
                    .unwrap(),
            ];
            if ambiguous {
                let failure = install_caller_logs(
                    &[seed],
                    model,
                    lists,
                    &journals,
                    CallerMmsProducerStartupLimits::default(),
                )
                .err()
                .unwrap();
                assert_eq!(failure.index, 0);
            } else {
                let installed = install_caller_logs(
                    &[seed],
                    model,
                    lists,
                    &journals,
                    CallerMmsProducerStartupLimits::default(),
                )
                .unwrap();
                assert_eq!(installed[0].identity, lists.identity(SET, 0).unwrap());
                assert!(!installed[0].control.enabled());
                assert_eq!(installed[0].control.entries(), 0);
                let failure = install_caller_logs(
                    &[seed, seed],
                    model,
                    lists,
                    &journals,
                    CallerMmsProducerStartupLimits::default(),
                )
                .err()
                .unwrap();
                assert_eq!(failure.index, 1);
                let mut invalid = seed;
                invalid.binding.name = "missing";
                let failure = install_caller_logs(
                    &[seed, invalid],
                    model,
                    lists,
                    &journals,
                    CallerMmsProducerStartupLimits::default(),
                )
                .err()
                .unwrap();
                assert_eq!(failure.index, 1);
                assert!(
                    install_caller_logs(
                        &[seed],
                        model,
                        lists,
                        &journals,
                        CallerMmsProducerStartupLimits::default()
                    )
                    .is_ok()
                );
            }
            assert!(journals.iter().all(CallerJournalStore::is_empty));
            assert_eq!(bytes, [[0x77; 512]; 2]);
        }
        assert!(
            install_caller_logs::<0>(
                &[],
                model,
                lists,
                &[],
                CallerMmsProducerStartupLimits::default()
            )
            .unwrap()
            .is_empty()
        );
    });
}
#[test]
fn log_and_journal_startup_drive_original_lg_service() {
    fixture(false, |model, lists, data_set| {
        for integrity_reason in [false, true] {
            let seed = log(data_set).with_integrity_reason(integrity_reason);
            let mut bytes = [0x66; 512];
            let mut slots = [CallerJournalRecordSlot::new(&mut bytes)];
            let journal_seed = CallerMmsJournalSeed {
                name: ObjectName::DomainSpecific {
                    domain_id: b"LD",
                    item_id: b"LLN0$events",
                },
                variable: "EntryData",
            };
            let mut journal = journal_seed
                .install(&mut slots, CallerJournalStoreLimits::default())
                .unwrap();
            let mut installed = seed
                .install(
                    model,
                    lists,
                    &journal,
                    CallerMmsProducerStartupLimits::default(),
                )
                .unwrap();
            assert!(!installed.control.enabled());
            assert_eq!(installed.control.entries(), 0);
            assert_eq!(installed.control.integrity_period(), Some(100));
            assert_eq!(installed.control.integrity_at(), None);
            let mut attributes = [CallerMmsLcbAttribute::Enabled; 1];
            let mut commands = [CallerMmsLogCommand::Enable(false); 1];
            let mut results = [WriteResult::Success; 1];
            let mut policy = Permit;
            let mut endpoint = CallerMmsLcbService::new(
                &mut installed.control,
                &journal,
                installed.binding,
                CallerMmsLcbServiceContext {
                    association: CallerMmsReportAssociation {
                        id: 7,
                        generation: 1,
                    },
                    now: 0,
                },
                CallerMmsLcbServiceWorkspace {
                    attributes: &mut attributes,
                    commands: &mut commands,
                    results: &mut results,
                },
                &mut policy,
                ServerServiceLimits::default(),
            )
            .unwrap()
            .with_metadata(seed.metadata)
            .unwrap();
            let mut item = [0; 128];
            let name = seed
                .binding
                .attribute_into(CallerMmsLcbAttribute::Enabled, 128, &mut item)
                .unwrap();
            let mut output = [0; 1024];
            endpoint
                .handle_service(
                    BorrowedServerRequest {
                        invoke_id: 2,
                        value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
                            variables: BorrowedVariableAccess::ListOfVariables(
                                BorrowedVariables::from_names(&[name]),
                            ),
                            values: BorrowedDataValues::from_slice(&[BorrowedData::Boolean(true)]),
                        }),
                    },
                    &mut output,
                )
                .unwrap();
            assert!(installed.control.enabled());
            assert_eq!(installed.control.integrity_at(), Some(100));
            assert!(journal.is_empty());
            let mut value = [0; 3]; // Exactly one encoded MMS Boolean in either journal format.
            let members = [CallerMmsSnapshotMember {
                index: 0,
                variable: BorrowedVariableSpecification {
                    name: INPUT,
                    alternate_access: None,
                },
                reference: Some(REFERENCE),
            }];
            let record = CallerMmsJournalRecord {
                entry_id: &[1; 8],
                time: &[0, 0, 0, 1, 0, 0],
                time_key: 1,
                tags: &[REFERENCE.as_bytes()],
            };
            if integrity_reason {
                let mut short = [0; 2];
                assert!(
                    installed
                        .control
                        .poll_snapshot(
                            100,
                            model,
                            &mut journal,
                            CallerMmsLogSnapshot {
                                members: &members,
                                projection: Default::default(),
                                values: &mut [CallerMmsWriteBuffer::new(&mut short)],
                                record,
                            }
                        )
                        .is_err()
                );
                assert!(journal.is_empty());
                assert_eq!(installed.control.entries(), 0);
                assert_eq!(installed.control.integrity_at(), Some(100));
            }
            let snapshot = CallerMmsLogSnapshot {
                members: &members,
                projection: Default::default(),
                values: &mut [CallerMmsWriteBuffer::new(&mut value)],
                record,
            };
            assert!(
                installed
                    .control
                    .poll_snapshot(100, model, &mut journal, snapshot)
                    .unwrap()
            );
            let query = BorrowedJournalQuery {
                name: journal.name(),
                start: None,
                stop: None,
                after: None,
                variables: BorrowedJournalFilters::from_slice(&[]),
            };
            let limits = JournalLimits::default();
            let n = journal
                .encode_read_response_into(3, query, |_| Some(1), limits, &mut output)
                .unwrap();
            let (_, page) = decode_read_journal_borrowed(&output[..n], limits).unwrap();
            assert_eq!(page.entries.len(), 1);
            let vars = page.entries.iter().next().unwrap().variables;
            assert_eq!(vars.len(), 1);
            let var = vars.iter().next().unwrap();
            assert_eq!(var.tag, REFERENCE.as_bytes());
            if integrity_reason {
                let BorrowedData::Structure(fields) = var.value else {
                    panic!("expected integrity reason");
                };
                assert_eq!(
                    fields.iter().collect::<Vec<_>>(),
                    [
                        BorrowedData::Boolean(false),
                        BorrowedData::BitString(BitString {
                            unused_bits: 2,
                            bytes: &[8]
                        })
                    ]
                );
            } else {
                assert_eq!(var.value, BorrowedData::Boolean(false));
            }
        }
    });
}
#[test]
fn report_refusal_returns_original_bytes_and_log_permissions_are_enforced() {
    fixture(false, |model, lists, data_set| {
        for mode in 0..6 {
            let mut seed = report(ReportClass::Unbuffered, data_set);
            match mode {
                0 => seed.buffer_time = 18,
                1 => seed.references = &["LD/wrong"],
                2 => seed.trigger_bits = 0x80,
                3 => seed.options = [0x80, 0],
                4 => seed.data_set_reference = "LD/missing",
                _ => {}
            }
            let mut bytes = [0x77; 256];
            let mut slots = [CallerMmsReportChangeSlot::new(Some(REFERENCE), &mut bytes)];
            let mut changes =
                CallerMmsReportChangeBuffer::attach(&mut slots, 17, DataLimits::default(), 1)
                    .unwrap();
            if mode == 5 {
                changes.clear(10).unwrap();
            }
            let mut failure = seed
                .install(
                    model,
                    lists,
                    changes,
                    CallerMmsProducerStartupLimits::default(),
                )
                .unwrap_err();
            assert_eq!(failure.buffer.pending_count(), 0);
            assert_eq!(failure.buffer.member_reference(0), Some(REFERENCE));
            if mode == 5 {
                assert!(failure.buffer.clear(0).is_err());
            }
            assert_eq!(bytes, [0x77; 256]);
        }
    });
    fixture(true, |model, lists, data_set| {
        let mut bytes = [0; 256];
        let mut slots = [CallerJournalRecordSlot::new(&mut bytes)];
        let journal = CallerMmsJournalSeed {
            name: ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"LLN0$events",
            },
            variable: "EntryData",
        }
        .install(&mut slots, CallerJournalStoreLimits::default())
        .unwrap();
        assert!(
            log(data_set)
                .install(
                    model,
                    lists,
                    &journal,
                    CallerMmsProducerStartupLimits::default()
                )
                .is_err()
        );
        assert!(journal.is_empty());
        assert_eq!(lists.len(), 1);
    });
}

#[test]
fn same_names_and_base_types_do_not_admit_a_different_registered_member_order() {
    fixture(false, |model, lists, source| {
        let other = ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: ITEMS[1],
        };
        let actual_names = [INPUT, other];
        let expected_names = [other, INPUT];
        let identity = lists.identity(SET, 0).unwrap();
        let updates = [CallerNamedListUpdate::Replace {
            expected: identity,
            association: 0,
            definition: BorrowedNamedVariableList {
                name: SET,
                variables: BorrowedVariables::from_names(&actual_names),
            },
            owner: None,
            deletable: false,
        }];
        let mut scratch = [0; 256];
        let mut staging = [CallerNamedListUpdateSlot::new(&mut scratch)];
        let mut output = [None];
        lists
            .prepare_update_batch(
                model,
                &updates,
                CallerMmsReadLimits::default(),
                1,
                &mut staging,
            )
            .unwrap()
            .commit_into(&mut output)
            .unwrap();
        let original = lists.identity(SET, 0).unwrap();
        let mut bytes = [0; 256];
        let length = encode_define_named_variable_list_request_into(
            0,
            BorrowedNamedVariableList {
                name: SET,
                variables: BorrowedVariables::from_names(&expected_names),
            },
            VariableAccessLimits::default(),
            &mut bytes,
        )
        .unwrap();
        let schemas = [source.encoded_types[0]; 2];
        let descriptor = CallerMmsDataSetSeed {
            encoded_definition: &bytes[..length],
            encoded_types: &schemas,
        };
        let mut seed = report(ReportClass::Unbuffered, descriptor);
        seed.references = &["LD/LLN0$LG$logger$LogEna", REFERENCE];
        let mut memory = [[0xa5; 64]; 2];
        let mut index = 0;
        let mut slots = memory.each_mut().map(|b| {
            let r = seed.references[index];
            index += 1;
            CallerMmsReportChangeSlot::new(Some(r), b)
        });
        let buffer =
            CallerMmsReportChangeBuffer::attach(&mut slots, 17, DataLimits::default(), 2).unwrap();
        assert!(matches!(
            seed.install(
                model,
                lists,
                buffer,
                CallerMmsProducerStartupLimits::default()
            )
            .unwrap_err()
            .error,
            CallerMmsProducerStartupError::Configuration
        ));
        assert_eq!(lists.identity(SET, 0).unwrap(), original);
        assert_eq!(memory, [[0xa5; 64]; 2]);
    });
}

#[test]
fn caller_type_iterator_cannot_hide_missing_or_extra_schema_entries() {
    struct Forged<'a> {
        schema: &'a [u8],
        remaining: usize,
    }
    impl<'a> Iterator for Forged<'a> {
        type Item = &'a [u8];
        fn next(&mut self) -> Option<Self::Item> {
            if self.remaining == 0 {
                None
            } else {
                self.remaining -= 1;
                Some(self.schema)
            }
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            (1, Some(1))
        }
    }
    impl ExactSizeIterator for Forged<'_> {
        fn len(&self) -> usize {
            1
        }
    }
    fixture(false, |model, _, source| {
        let limits = VariableAccessLimits::default();
        let types = TypeLimits::default();
        assert!(
            definition_from_caller_types(
                source.encoded_definition,
                source.encoded_types.iter().copied(),
                model,
                limits,
                types
            )
            .is_ok()
        );
        for remaining in [0, 2] {
            assert!(matches!(
                definition_from_caller_types(
                    source.encoded_definition,
                    Forged {
                        schema: source.encoded_types[0],
                        remaining
                    },
                    model,
                    limits,
                    types
                ),
                Err(CallerMmsServiceInstallationError::Schema { .. })
            ));
        }
    });
}
