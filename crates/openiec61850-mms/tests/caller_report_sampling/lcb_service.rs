//! Original LCB/history through protected MMS scalar transactions, late refusals and retries.
use super::*;
use core::cell::Cell;
use openiec61850_mms::{BitString, journal::*, runner::BorrowedMmsRequest};
#[path = "lcb_service/destinations.rs"]
mod destinations;
#[path = "lcb_service/group.rs"]
mod group;
#[path = "lcb_service/group_configuration.rs"]
mod group_configuration;
#[path = "lcb_service/lifecycle.rs"]
mod lifecycle;
#[path = "lcb_service/named.rs"]
mod named;
#[path = "lcb_service/selection.rs"]
mod selection;
type A = CallerMmsLcbAttribute;
const ATTRS: [A; 9] = [
    A::Enabled,
    A::DataSet,
    A::LogReference,
    A::Triggers,
    A::Period,
    A::OldEntry,
    A::NewEntry,
    A::OldTime,
    A::NewTime,
];
struct Policy<'a> {
    calls: &'a Cell<usize>,
    deny: Option<usize>,
    configuration: bool,
    deny_leaf: Option<A>,
    selections: bool,
}
impl CallerMmsLcbAccessPolicy for Policy<'_> {
    fn authorize_named_list(
        &mut self,
        context: CallerMmsLcbServiceContext,
        _: bool,
        list: CallerNamedList<'_>,
    ) -> bool {
        self.calls.set(self.calls.get() + 1);
        assert_eq!(context.association.id, 1);
        assert_eq!(list.owner, Some(1));
        self.configuration
    }
    fn authorize_selection(&mut self, _: CallerMmsLcbSelectionAccess<'_>) -> bool {
        self.calls.set(self.calls.get() + 1);
        self.selections
    }
    fn authorize_read_structure(
        &mut self,
        _: CallerMmsLcbServiceContext,
        _: usize,
        _: CallerMmsLcbReadTarget,
    ) -> bool {
        self.configuration
    }
    fn authorize_metadata(&mut self, _: CallerMmsLcbServiceContext, _: ObjectName<'_>) -> bool {
        self.calls.set(self.calls.get() + 1);
        self.configuration
    }
    fn authorize_batch(&mut self, _: CallerMmsLcbServiceContext, _: bool, _: usize) -> bool {
        self.calls.set(self.calls.get() + 1);
        self.deny != Some(usize::MAX)
    }
    fn authorize_attribute(
        &mut self,
        _: CallerMmsLcbServiceContext,
        i: usize,
        attribute: A,
        _: Option<BorrowedData<'_>>,
    ) -> bool {
        self.calls.set(self.calls.get() + 1);
        self.deny != Some(i) && self.deny_leaf != Some(attribute)
    }
    fn authorize_configuration(&mut self, _: CallerMmsLcbServiceContext) -> bool {
        self.calls.set(self.calls.get() + 1);
        self.configuration
    }
}
fn binding() -> CallerMmsLcbBinding<'static> {
    CallerMmsLcbBinding {
        domain: "LD",
        logical_node: "LLN0",
        name: "events",
        data_set: "LD/set",
        log_reference: "LD/LLN0$log",
    }
}
#[derive(Clone, Copy)]
struct ServiceOptions {
    roots: bool,
    components: bool,
    selections: bool,
    deny_leaf: Option<A>,
    access_depth: usize,
}
impl Default for ServiceOptions {
    fn default() -> Self {
        Self {
            roots: true,
            components: true,
            selections: true,
            deny_leaf: None,
            access_depth: VariableAccessLimits::default().max_alternate_access_depth,
        }
    }
}
fn service_fixture(
    history: bool,
    deny: Option<usize>,
    configuration: bool,
    test: impl FnOnce(&mut CallerMmsLcbService<'_, '_, '_, '_, '_, '_, Policy<'_>>, &Cell<usize>),
) {
    service_fixture_profile(
        history,
        deny,
        configuration,
        ServiceOptions::default(),
        test,
    );
}
fn service_fixture_profile(
    history: bool,
    deny: Option<usize>,
    configuration: bool,
    options: ServiceOptions,
    test: impl FnOnce(&mut CallerMmsLcbService<'_, '_, '_, '_, '_, '_, Policy<'_>>, &Cell<usize>),
) {
    fixture(true, |model| {
        let mut bytes = [[0; 256]; 2];
        let mut slots = bytes.each_mut().map(|b| CallerJournalRecordSlot::new(b));
        let mut journal = CallerJournalStore::attach(
            ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"LLN0$log",
            },
            &mut slots,
            CallerJournalStoreLimits::default(),
        )
        .unwrap();
        if history {
            for (id, time, key, values) in [
                (b"one".as_slice(), [0, 0, 0, 1], 1, [10, 20]),
                (b"two", [0, 0, 0, 2], 2, [30, 40]),
            ] {
                changes::with_write(model, values, |p| {
                    p.commit_logged(
                        &mut journal,
                        CallerMmsJournalRecord {
                            entry_id: id,
                            time: &time,
                            time_key: key,
                            ..changes::record()
                        },
                    )
                })
                .unwrap();
            }
        }
        let mut control = CallerMmsLogControl::new(2, TriggerOptions::from_wire(0x40).unwrap());
        let calls = Cell::new(0);
        let mut policy = Policy {
            calls: &calls,
            deny,
            configuration,
            deny_leaf: options.deny_leaf,
            selections: options.selections,
        };
        let mut attributes = [A::Enabled; 16];
        let mut read_targets = [CallerMmsLcbReadTarget::Attribute(A::Enabled); 16];
        let mut commands = [CallerMmsLogCommand::Enable(false); 16];
        let mut results = [WriteResult::Success; 16];
        let bad = CallerMmsLcbService::new(
            &mut control,
            &journal,
            CallerMmsLcbBinding {
                log_reference: "LD/other",
                ..binding()
            },
            CallerMmsLcbServiceContext {
                association: CallerMmsReportAssociation {
                    id: 1,
                    generation: 2,
                },
                now: 1,
            },
            CallerMmsLcbServiceWorkspace {
                attributes: &mut attributes,
                commands: &mut commands,
                results: &mut results,
            },
            &mut policy,
            ServerServiceLimits::default(),
        );
        assert!(matches!(bad, Err(CallerMmsLcbServiceError::Binding)));
        let mut limits = ServerServiceLimits::default();
        limits.services.variables.max_alternate_access_depth = options.access_depth;
        let mut service = CallerMmsLcbService::new(
            &mut control,
            &journal,
            binding(),
            CallerMmsLcbServiceContext {
                association: CallerMmsReportAssociation {
                    id: 1,
                    generation: 2,
                },
                now: 1,
            },
            CallerMmsLcbServiceWorkspace {
                attributes: &mut attributes,
                commands: &mut commands,
                results: &mut results,
            },
            &mut policy,
            limits,
        )
        .unwrap();
        if options.roots {
            service = service.with_read_targets(&mut read_targets);
        }
        if options.components {
            service = service.with_component_access();
        }
        test(&mut service, &calls);
    });
}
fn names<const N: usize>(attributes: [A; N], bytes: &mut [[u8; 64]; N]) -> [ObjectName<'_>; N] {
    // The binding is immutable static metadata; mapped domain bytes remain independently static.
    const B: CallerMmsLcbBinding<'static> = CallerMmsLcbBinding {
        domain: "LD",
        logical_node: "LLN0",
        name: "events",
        data_set: "LD/set",
        log_reference: "LD/LLN0$log",
    };
    let mut index = 0;
    bytes.each_mut().map(|bytes| {
        let attr = attributes[index];
        index += 1;
        B.attribute_into(attr, 64, bytes).unwrap()
    })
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
fn all_lg_scalars_read_original_history_and_return_exact_specification_without_observing_time() {
    for history in [false, true] {
        service_fixture(history, None, true, |service, calls| {
            let mut storage = [[0; 64]; 9];
            let names = names(ATTRS, &mut storage);
            let vars =
                BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&names));
            let mut input = [0; 1024];
            let used = encode_read_request_into(
                129,
                BorrowedReadRequest {
                    specification_with_result: true,
                    variables: vars,
                },
                &mut input,
            )
            .unwrap();
            let mut output = [0xa5; 2048];
            let mut short = [0xa5; 1];
            assert!(
                service
                    .adapter()
                    .handle_pdu(&input[..used], &mut short)
                    .is_err()
            );
            assert_eq!(calls.get(), 0);
            assert_eq!(short, [0xa5]);
            let size = service
                .adapter()
                .handle_pdu(&input[..used], &mut output)
                .unwrap();
            let (id, response) = decode_read_response_with_specification_borrowed(
                &output[..size],
                VariableAccessLimits::default(),
            )
            .unwrap();
            assert_eq!(id, 129);
            assert_eq!(response.variables, Some(vars));
            assert_eq!(calls.get(), 10);
            let expected = [
                BorrowedData::Boolean(false),
                BorrowedData::VisibleString(b"LD/set"),
                BorrowedData::VisibleString(b"LD/LLN0$log"),
                BorrowedData::BitString(BitString {
                    unused_bits: 2,
                    bytes: &[0x40],
                }),
                BorrowedData::Unsigned(0),
                BorrowedData::OctetString(if history { b"one" } else { b"" }),
                BorrowedData::OctetString(if history { b"two" } else { b"" }),
                BorrowedData::BinaryTime(if history { &[0, 0, 0, 1] } else { &[0; 6] }),
                BorrowedData::BinaryTime(if history { &[0, 0, 0, 2] } else { &[0; 6] }),
            ];
            for (actual, expected) in response.results.iter().zip(expected) {
                assert_eq!(actual, BorrowedAccessResult::Success(expected));
            }
            assert!(output[size..].iter().all(|b| *b == 0xa5));
            assert_eq!(service.control().last_now(), None);
        });
    }
}
#[test]
fn ordered_lg_configuration_commits_once_and_late_active_edit_preserves_original_deadline() {
    service_fixture(true, None, true, |service, calls| {
        let mut storage = [[0; 64]; 4];
        let n = names(
            [A::Enabled, A::Triggers, A::Period, A::Enabled],
            &mut storage,
        );
        let values = [
            BorrowedData::Boolean(false),
            BorrowedData::BitString(BitString {
                unused_bits: 2,
                bytes: &[0x48],
            }),
            BorrowedData::Unsigned(5),
            BorrowedData::Boolean(true),
        ];
        let mut output = [0xa5; 256];
        let BorrowedMmsRequest::Write(request) = write(&n, &values).value else {
            unreachable!()
        };
        let mut input = [0; 512];
        let used = encode_write_request_into(129, request, &mut input).unwrap();
        let size = service
            .adapter()
            .handle_pdu(&input[..used], &mut output)
            .unwrap();
        assert_eq!(
            decode_write_response_borrowed(&output[..size]).unwrap().0,
            129
        );
        assert_eq!(calls.get(), 6);
        assert!(service.control().enabled());
        assert_eq!(service.control().integrity_at(), Some(6));
        assert_eq!(service.control().entries(), 0);
        service.set_context(CallerMmsLcbServiceContext {
            association: CallerMmsReportAssociation {
                id: 1,
                generation: 2,
            },
            now: 5,
        });
        let mut storage = [[0; 64]; 3];
        let n = names([A::Enabled, A::Enabled, A::Period], &mut storage);
        let invalid = [
            BorrowedData::Boolean(false),
            BorrowedData::Boolean(true),
            BorrowedData::Unsigned(9),
        ];
        output.fill(0xa5);
        let before = calls.get();
        assert!(
            service
                .handle_service(write(&n, &invalid), &mut output)
                .is_err()
        );
        assert_eq!(calls.get(), before);
        assert_eq!(service.control().integrity_at(), Some(6));
        assert_eq!(service.control().last_now(), Some(1));
        assert!(output.iter().all(|b| *b == 0xa5));
        let mut storage = [[0; 64]; 1];
        let n = names([A::Enabled], &mut storage);
        service.set_context(CallerMmsLcbServiceContext {
            association: CallerMmsReportAssociation {
                id: 1,
                generation: 2,
            },
            now: 2,
        });
        service
            .handle_service(write(&n, &[BorrowedData::Boolean(false)]), &mut output)
            .unwrap();
        assert!(!service.control().enabled());
        assert_eq!(service.control().integrity_at(), None);
    });
}
#[test]
fn lg_short_reply_bad_scalars_late_denial_and_configuration_lease_preserve_control() {
    for deny in [None, Some(1), Some(usize::MAX)] {
        for configuration in [false, true] {
            service_fixture(false, deny, configuration, |service, calls| {
                let mut storage = [[0; 64]; 2];
                let n = names([A::Period, A::Enabled], &mut storage);
                let values = [BorrowedData::Unsigned(5), BorrowedData::Boolean(true)];
                let mut short = [0xa5; 1];
                assert!(
                    service
                        .handle_service(write(&n, &values), &mut short)
                        .is_err()
                );
                assert_eq!(calls.get(), 0);
                assert_eq!(short, [0xa5]);
                let mut output = [0xa5; 256];
                assert!(
                    service
                        .handle_service(
                            write(
                                &n,
                                &[
                                    BorrowedData::Unsigned(u64::from(u32::MAX) + 1),
                                    BorrowedData::Boolean(true)
                                ]
                            ),
                            &mut output
                        )
                        .is_err()
                );
                assert_eq!(calls.get(), 0);
                let result = service.handle_service(write(&n, &values), &mut output);
                assert_eq!(result.is_ok(), deny.is_none() && configuration);
                if result.is_err() {
                    assert!(!service.control().enabled());
                    assert_eq!(service.control().last_now(), None);
                    assert_eq!(service.control().integrity_period(), None);
                    assert!(output.iter().all(|b| *b == 0xa5));
                }
            });
        }
    }
}
#[test]
fn fixed_lg_metadata_and_malformed_names_refuse_before_policy() {
    service_fixture(false, None, true, |service, calls| {
        let mut output = [0xa5; 256];
        for attr in [A::DataSet, A::LogReference, A::OldEntry, A::NewTime] {
            let mut storage = [[0; 64]; 1];
            let n = names([attr], &mut storage);
            assert!(
                service
                    .handle_service(
                        write(&n, &[BorrowedData::VisibleString(b"changed")]),
                        &mut output
                    )
                    .is_err()
            );
        }
        let n = [ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LLN0$LG$other$LogEna",
        }];
        assert!(
            service
                .handle_service(write(&n, &[BorrowedData::Boolean(true)]), &mut output)
                .is_err()
        );
        let mut storage = [[0; 64]; 1];
        let n = names([A::Triggers], &mut storage);
        assert!(
            service
                .handle_service(
                    write(
                        &n,
                        &[BorrowedData::BitString(BitString {
                            unused_bits: 2,
                            bytes: &[0x80]
                        })]
                    ),
                    &mut output
                )
                .is_err()
        );
        assert_eq!(calls.get(), 0);
        assert!(output.iter().all(|b| *b == 0xa5));
    });
}
#[test]
fn paired_lg_negative_responder_preflights_and_returns_original_invoke_without_commit() {
    use openiec61850_mms::error_pdu::*;
    service_fixture(false, Some(1), true, |service, calls| {
        let mut storage = [[0; 64]; 2];
        let n = names([A::Period, A::Enabled], &mut storage);
        let values = [BorrowedData::Unsigned(5), BorrowedData::Boolean(true)];
        let BorrowedMmsRequest::Write(request) = write(&n, &values).value else {
            unreachable!()
        };
        let mut input = [0; 256];
        let used = encode_write_request_into(129, request, &mut input).unwrap();
        let classes = [ErrorClass { class: 7, value: 3 }];
        let mut map = |_: BorrowedServerRequest<'_>, _: &CallerMmsLcbServiceError| Some(0);
        let limits = service.service_limits();
        let mut output = [0xa5; 256];
        let mut responder =
            CallerMmsErrorResponder::new(service, &mut map, &classes, limits).unwrap();
        assert!(
            responder
                .adapter()
                .handle_pdu(&input[..used], &mut output[..1])
                .is_err()
        );
        assert_eq!(calls.get(), 0);
        assert!(output.iter().all(|b| *b == 0xa5));
        let size = responder
            .adapter()
            .handle_pdu(&input[..used], &mut output)
            .unwrap();
        let negative = decode_confirmed_error(&output[..size]).unwrap();
        assert_eq!(negative.invoke_id, 129);
        assert_eq!(negative.service_error.error_class, classes[0]);
        assert_eq!(calls.get(), 3);
        assert!(!service.control().enabled());
        assert_eq!(service.control().last_now(), None);
    });
}

#[test]
fn lcb_metadata_declares_full_tree_without_inferring_history_widths_or_granting_read_access() {
    use openiec61850_mms::variable_access::type_description::*;
    service_fixture(true, None, true, |service, calls| {
        let profile = CallerMmsLcbMetadata {
            maximum_entry_id: 16,
            includes_date: false,
        };
        service.configure_metadata(Some(profile)).unwrap();
        assert!(
            service
                .configure_metadata(Some(CallerMmsLcbMetadata {
                    includes_date: true,
                    ..profile
                }))
                .is_err()
        );
        assert!(
            service
                .configure_metadata(Some(CallerMmsLcbMetadata {
                    maximum_entry_id: 0,
                    ..profile
                }))
                .is_err()
        );
        let mut names_bytes = [[0; 64]; 11];
        let binding = binding();
        let names = binding.metadata_names_into(&mut names_bytes).unwrap();
        let mut output = [0xa5; 1024];
        for (i, name) in names.iter().enumerate() {
            let request = BorrowedServerRequest {
                invoke_id: 42,
                value: BorrowedMmsRequest::GetVariableAccessAttributes {
                    name: *name,
                    limits: TypeLimits::default(),
                },
            };
            let before = calls.get();
            assert!(service.handle_service(request, &mut output[..1]).is_err());
            assert_eq!(calls.get(), before);
            assert_eq!(output, [0xa5; 1024]);
            let length = service.handle_service(request, &mut output).unwrap();
            let (id, metadata) =
                decode_response_borrowed(&output[..length], TypeLimits::default()).unwrap();
            assert_eq!(id, 42);
            assert!(!metadata.deletable);
            match (i, metadata.description.node()) {
                (0, BorrowedTypeDescription::Structure(c)) => assert_eq!(c.len(), 1),
                (1, BorrowedTypeDescription::Structure(c)) => assert_eq!(c.len(), 9),
                (2, BorrowedTypeDescription::Boolean)
                | (3 | 4, BorrowedTypeDescription::VisibleString(-129))
                | (9, BorrowedTypeDescription::BitString(6))
                | (10, BorrowedTypeDescription::Unsigned(32))
                | (7 | 8, BorrowedTypeDescription::OctetString(-16))
                | (5 | 6, BorrowedTypeDescription::BinaryTime(false)) => (),
                other => panic!("unexpected LG schema {other:?}"),
            }
            output.fill(0xa5);
            // Each request's complete-PDU budget applies before metadata permission,
            // including after a successful disclosure of this same original schema.
            let before = calls.get();
            let limited = BorrowedServerRequest {
                invoke_id: 42,
                value: BorrowedMmsRequest::GetVariableAccessAttributes {
                    name: *name,
                    limits: TypeLimits {
                        max_pdu_size: length - 1,
                        ..Default::default()
                    },
                },
            };
            assert!(service.handle_service(limited, &mut output).is_err());
            assert_eq!(calls.get(), before);
            assert_eq!(output, [0xa5; 1024]);
        }
        assert_eq!(service.control().last_now(), None);
    });
    service_fixture(false, None, false, |service, calls| {
        service
            .configure_metadata(Some(CallerMmsLcbMetadata {
                maximum_entry_id: 16,
                includes_date: false,
            }))
            .unwrap();
        let request = BorrowedServerRequest {
            invoke_id: 1,
            value: BorrowedMmsRequest::GetVariableAccessAttributes {
                name: ObjectName::DomainSpecific {
                    domain_id: b"LD",
                    item_id: b"LLN0$LG$events$LogEna",
                },
                limits: TypeLimits::default(),
            },
        };
        let mut output = [0xa5; 128];
        assert!(matches!(
            service.handle_service(request, &mut output),
            Err(CallerMmsLcbServiceError::Denied(None))
        ));
        assert_eq!(calls.get(), 1);
        assert_eq!(output, [0xa5; 128]);
    });
}

#[test]
fn whole_lcb_and_group_reads_match_original_leaves_and_declared_schema_without_clock_changes() {
    for (history, includes_date) in [(false, false), (false, true), (true, false)] {
        service_fixture(history, None, true, |service, calls| {
            service
                .configure_metadata(Some(CallerMmsLcbMetadata {
                    maximum_entry_id: 16,
                    includes_date,
                }))
                .unwrap();
            let names = [
                ObjectName::DomainSpecific {
                    domain_id: b"LD",
                    item_id: b"LLN0$LG$events",
                },
                ObjectName::DomainSpecific {
                    domain_id: b"LD",
                    item_id: b"LLN0$LG",
                },
                ObjectName::DomainSpecific {
                    domain_id: b"LD",
                    item_id: b"LLN0$LG$events$OldEntr",
                },
            ];
            let vars =
                BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&names));
            let request = BorrowedServerRequest {
                invoke_id: u32::MAX,
                value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                    specification_with_result: true,
                    variables: vars,
                }),
            };
            let mut output = [0xa5; 2048];
            assert!(service.handle_service(request, &mut output[..1]).is_err());
            assert_eq!(calls.get(), 0);
            assert_eq!(output, [0xa5; 2048]);
            let used = service.handle_service(request, &mut output).unwrap();
            let (id, response) = decode_read_response_with_specification_borrowed(
                &output[..used],
                VariableAccessLimits::default(),
            )
            .unwrap();
            assert_eq!(id, u32::MAX);
            assert_eq!(response.variables, Some(vars));
            let values: Vec<_> = response.results.iter().collect();
            let BorrowedAccessResult::Success(BorrowedData::Structure(control)) = values[0] else {
                panic!("LCB structure");
            };
            let BorrowedAccessResult::Success(BorrowedData::Structure(group)) = values[1] else {
                panic!("LG structure");
            };
            assert_eq!(
                group.iter().collect::<Vec<_>>(),
                [BorrowedData::Structure(control)]
            );
            let expected = [
                BorrowedData::Boolean(false),
                BorrowedData::VisibleString(b"LD/LLN0$log"),
                BorrowedData::VisibleString(b"LD/set"),
                BorrowedData::BinaryTime(if history {
                    &[0, 0, 0, 1]
                } else if includes_date {
                    &[0; 6]
                } else {
                    &[0; 4]
                }),
                BorrowedData::BinaryTime(if history {
                    &[0, 0, 0, 2]
                } else if includes_date {
                    &[0; 6]
                } else {
                    &[0; 4]
                }),
                BorrowedData::OctetString(if history { b"one" } else { b"" }),
                BorrowedData::OctetString(if history { b"two" } else { b"" }),
                BorrowedData::BitString(BitString {
                    unused_bits: 2,
                    bytes: &[0x40],
                }),
                BorrowedData::Unsigned(0),
            ];
            assert_eq!(control.iter().collect::<Vec<_>>(), expected);
            assert_eq!(values[2], BorrowedAccessResult::Success(expected[5]));
            assert_eq!(calls.get(), 20); // One batch plus 9 + 9 + 1 leaf admissions.
            assert!(output[used..].iter().all(|b| *b == 0xa5));
            let mut metadata = [0; 1024];
            for (name, value) in names[..2].iter().zip(values.iter()) {
                let used = service
                    .handle_service(
                        BorrowedServerRequest {
                            invoke_id: 1,
                            value: BorrowedMmsRequest::GetVariableAccessAttributes {
                                name: *name,
                                limits: TypeLimits::default(),
                            },
                        },
                        &mut metadata,
                    )
                    .unwrap();
                let (_, schema) =
                    decode_response_borrowed(&metadata[..used], TypeLimits::default()).unwrap();
                let BorrowedAccessResult::Success(value) = value else {
                    panic!("value");
                };
                assert!(schema.description.accepts_value(*value));
            }
            assert_eq!(service.control().last_now(), None);
        });
    }
}

#[test]
fn whole_read_refusals_check_root_and_last_leaf_without_publishing_or_broadening_legacy_api() {
    for (roots, permission, deny_leaf, callbacks) in [
        (false, true, None, 0),
        (true, false, None, 1),
        (true, true, Some(A::Period), 10),
    ] {
        service_fixture_profile(
            true,
            None,
            permission,
            ServiceOptions {
                roots,
                components: roots,
                deny_leaf,
                ..ServiceOptions::default()
            },
            |service, calls| {
                let names = [ObjectName::DomainSpecific {
                    domain_id: b"LD",
                    item_id: b"LLN0$LG$events",
                }];
                let request = BorrowedServerRequest {
                    invoke_id: 2,
                    value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                        specification_with_result: false,
                        variables: BorrowedVariableAccess::ListOfVariables(
                            BorrowedVariables::from_names(&names),
                        ),
                    }),
                };
                let mut output = [0xa5; 1024];
                assert!(service.handle_service(request, &mut output).is_err());
                assert_eq!(calls.get(), callbacks);
                assert_eq!(output, [0xa5; 1024]);
                assert_eq!(service.control().last_now(), None);
            },
        );
    }
    service_fixture(true, None, true, |service, calls| {
        let names = [
            ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"LLN0$LG$events",
            },
            ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"LLN0$LG$foreign",
            },
        ];
        let mut output = [0xa5; 1024];
        let request = BorrowedServerRequest {
            invoke_id: 2,
            value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                specification_with_result: false,
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                    &names,
                )),
            }),
        };
        assert!(matches!(
            service.handle_service(request, &mut output),
            Err(CallerMmsLcbServiceError::Access)
        ));
        assert_eq!(calls.get(), 0);
        assert_eq!(output, [0xa5; 1024]);
    });
}
