//! Shared client/server RCB scalar mapping and atomic multi-command wire dispatch.
use super::*;
use core::cell::Cell;
use openiec61850_mms::{caller_ied::rcb::*, error_pdu::*, runner::BorrowedMmsRequest};
const OWNER: CallerMmsReportAssociation = CallerMmsReportAssociation {
    id: 1,
    generation: 10,
};
const OTHER: CallerMmsReportAssociation = CallerMmsReportAssociation {
    id: 1,
    generation: 11,
};
struct Policy<'a> {
    calls: &'a Cell<usize>,
    deny: Option<usize>,
    configuration: bool,
}
impl CallerMmsRcbAccessPolicy for Policy<'_> {
    fn authorize_configuration(&mut self, _: CallerMmsRcbServiceContext) -> bool {
        self.calls.set(self.calls.get() + 1);
        self.configuration
    }
    fn authorize_batch(&mut self, _: CallerMmsRcbServiceContext, _: bool, _: usize) -> bool {
        self.calls.set(self.calls.get() + 1);
        self.deny != Some(usize::MAX)
    }
    fn authorize_attribute(
        &mut self,
        _: CallerMmsRcbServiceContext,
        index: usize,
        _: CallerRcbAttribute,
        _: Option<BorrowedData<'_>>,
    ) -> bool {
        self.calls.set(self.calls.get() + 1);
        self.deny != Some(index)
    }
}
fn reference(class: ReportClass) -> CallerRcbReference<'static> {
    CallerRcbReference::new("LD", "LLN0", "r1", class).unwrap()
}
fn binding(class: ReportClass) -> CallerMmsRcbBinding<'static> {
    CallerMmsRcbBinding {
        reference: reference(class),
        report_id: "sample",
        data_set: "LD/set",
        options: ReportOptions::from_wire([0x54, 0]).unwrap(),
        configuration_revision: 7,
    }
}
fn fixture_service(
    class: ReportClass,
    deny: Option<usize>,
    test: impl FnOnce(&mut CallerMmsRcbService<'_, '_, '_, '_, '_, '_, Policy<'_>>, &Cell<usize>),
) {
    fixture_service_with_configuration(class, deny, false, test);
}
fn fixture_service_with_configuration(
    class: ReportClass,
    deny: Option<usize>,
    configuration: bool,
    test: impl FnOnce(&mut CallerMmsRcbService<'_, '_, '_, '_, '_, '_, Policy<'_>>, &Cell<usize>),
) {
    let mut a = [0; 64];
    let mut b = [0; 64];
    let mut slots = [
        CallerMmsReportChangeSlot::new(Some("LD/a"), &mut a),
        CallerMmsReportChangeSlot::new(Some("LD/b"), &mut b),
    ];
    let changes =
        CallerMmsReportChangeBuffer::attach(&mut slots, 1, DataLimits::default(), 2).unwrap();
    let mut runtime = CallerMmsReportRuntime::new(
        config(class, 0x7c, Some(10)),
        if class == ReportClass::Buffered {
            65535
        } else {
            255
        },
        changes,
    )
    .unwrap();
    let calls = Cell::new(0);
    let mut policy = Policy {
        calls: &calls,
        deny,
        configuration,
    };
    let mut attributes = [CallerRcbAttribute::Unbuffered(UrcbAttribute::ReportId); 16];
    let mut commands = [CallerMmsReportCommand::Enable(false); 16];
    let mut results = [WriteResult::Success; 16];
    let mut service = CallerMmsRcbService::new(
        &mut runtime,
        binding(class),
        CallerMmsRcbServiceContext {
            association: OWNER,
            now: 1,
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
    test(&mut service, &calls);
}
#[path = "configuration.rs"]
mod configuration;
fn names<const N: usize>(
    class: ReportClass,
    attributes: [CallerRcbAttribute; N],
    storage: &mut [[u8; 64]; N],
) -> [ObjectName<'_>; N] {
    let mut index = 0;
    storage.each_mut().map(|bytes| {
        let a = attributes[index];
        index += 1;
        reference(class).attribute_into(a, 64, bytes).unwrap()
    })
}
fn ur(a: UrcbAttribute) -> CallerRcbAttribute {
    CallerRcbAttribute::Unbuffered(a)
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
fn scalar_read_with_original_specification_has_client_valid_widths_bits_and_values() {
    for class in [ReportClass::Unbuffered, ReportClass::Buffered] {
        fixture_service(class, None, |service, calls| {
            let attributes = [
                UrcbAttribute::ReportId,
                UrcbAttribute::ReportEnabled,
                UrcbAttribute::DataSet,
                UrcbAttribute::ConfigurationRevision,
                UrcbAttribute::OptionalFields,
                UrcbAttribute::BufferTime,
                UrcbAttribute::SequenceNumber,
                UrcbAttribute::TriggerOptions,
                UrcbAttribute::IntegrityPeriod,
                UrcbAttribute::GeneralInterrogation,
            ]
            .map(|a| {
                if class == ReportClass::Unbuffered {
                    ur(a)
                } else if a == UrcbAttribute::SequenceNumber {
                    CallerRcbAttribute::Buffered(BrcbAttribute::SequenceNumber)
                } else {
                    CallerRcbAttribute::Buffered(BrcbAttribute::Common(a))
                }
            });
            let mut storage = [[0; 64]; 10];
            let names = names(class, attributes, &mut storage);
            let vars =
                BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&names));
            let mut input = [0; 512];
            let length = encode_read_request_into(
                129,
                BorrowedReadRequest {
                    specification_with_result: true,
                    variables: vars,
                },
                &mut input,
            )
            .unwrap();
            let mut output = [0xa5; 1024];
            let size = service
                .adapter()
                .handle_pdu(&input[..length], &mut output)
                .unwrap();
            assert_eq!(calls.get(), 11);
            let (id, response) = decode_read_response_with_specification_borrowed(
                &output[..size],
                VariableAccessLimits::default(),
            )
            .unwrap();
            assert_eq!(id, 129);
            assert_eq!(response.variables, Some(vars));
            let values = response
                .results
                .iter()
                .map(|r| {
                    let BorrowedAccessResult::Success(value) = r else {
                        panic!()
                    };
                    value
                })
                .collect::<Vec<_>>();
            for (a, value) in attributes.into_iter().zip(values.iter()) {
                CallerRcbValue::read(a, *value).unwrap();
            }
            assert_eq!(values[0], BorrowedData::VisibleString(b"sample"));
            assert_eq!(values[3], BorrowedData::Unsigned(7));
            assert_eq!(values[5], BorrowedData::Unsigned(1));
            assert_eq!(
                values[6],
                BorrowedData::Unsigned(if class == ReportClass::Buffered {
                    65535
                } else {
                    255
                })
            );
            assert_eq!(
                values[7],
                BorrowedData::BitString(openiec61850_mms::BitString {
                    unused_bits: 2,
                    bytes: &[0x7c]
                })
            );
            assert_eq!(values[8], BorrowedData::Unsigned(10));
            assert!(output[size..].iter().all(|b| *b == 0xa5));
            if class == ReportClass::Buffered {
                let mut storage = [[0; 64]; 2];
                let names = self::names(
                    class,
                    [
                        CallerRcbAttribute::Buffered(BrcbAttribute::Common(
                            UrcbAttribute::ReportEnabled,
                        )),
                        CallerRcbAttribute::Buffered(BrcbAttribute::Common(
                            UrcbAttribute::GeneralInterrogation,
                        )),
                    ],
                    &mut storage,
                );
                let values = [BorrowedData::Boolean(true); 2];
                service
                    .handle_service(write(&names, &values), &mut output)
                    .unwrap();
                assert_eq!(service.runtime().owner(), Some(OWNER));
                assert!(service.runtime().clock().is_enabled());
                assert_eq!(service.runtime().clock().sequence(), 65535);
                service.set_context(CallerMmsRcbServiceContext {
                    association: OTHER,
                    now: 2,
                });
                assert!(matches!(
                    service.handle_service(write(&names, &values), &mut output),
                    Err(CallerMmsRcbServiceError::Runtime(
                        CallerMmsReportRuntimeError::Owner
                    ))
                ));
            }
        });
    }
}
#[test]
fn every_short_write_ack_precedes_callbacks_and_atomic_reserve_enable_gi() {
    fixture_service(ReportClass::Unbuffered, None, |service, calls| {
        let mut storage = [[0; 64]; 3];
        let names = names(
            ReportClass::Unbuffered,
            [
                ur(UrcbAttribute::Reserved),
                ur(UrcbAttribute::ReportEnabled),
                ur(UrcbAttribute::GeneralInterrogation),
            ],
            &mut storage,
        );
        let values = [BorrowedData::Boolean(true); 3];
        let request = write(&names, &values);
        let mut expected = [0; 128];
        let required =
            encode_write_response_into(129, &[WriteResult::Success; 3], &mut expected).unwrap();
        for capacity in 0..required {
            let mut output = [0xa5; 128];
            assert!(
                service
                    .handle_service(request, &mut output[..capacity])
                    .is_err()
            );
            assert_eq!(calls.get(), 0);
            assert_eq!(output, [0xa5; 128]);
            assert_eq!(service.runtime().owner(), None);
            assert!(!service.runtime().clock().is_enabled());
        }
        let BorrowedMmsRequest::Write(payload) = request.value else {
            panic!()
        };
        let mut input = [0; 256];
        let n = encode_write_request_into(129, payload, &mut input).unwrap();
        let mut output = [0xa5; 128];
        let n = service
            .adapter()
            .handle_pdu(&input[..n], &mut output)
            .unwrap();
        assert_eq!(&output[..n], &expected[..required]);
        assert_eq!(calls.get(), 4);
        assert_eq!(service.runtime().owner(), Some(OWNER));
        assert!(service.runtime().clock().is_enabled());
        assert_eq!(service.runtime().wake_at(), Some(1));
        assert_eq!(service.runtime().clock().sequence(), 255);
        service.set_context(CallerMmsRcbServiceContext {
            association: OTHER,
            now: u64::MAX,
        });
        let mut output = [0xa5; 128];
        assert!(matches!(
            service.handle_service(request, &mut output),
            Err(CallerMmsRcbServiceError::Runtime(
                CallerMmsReportRuntimeError::Owner
            ))
        ));
        assert_eq!(service.runtime().owner(), Some(OWNER));
        assert_eq!(output, [0xa5; 128]);
    });
}
#[test]
fn late_command_scalar_metadata_and_policy_refusals_leave_original_runtime_and_output() {
    for failure in 0..6 {
        fixture_service(
            ReportClass::Unbuffered,
            if failure == 4 {
                Some(1)
            } else if failure == 5 {
                Some(usize::MAX)
            } else {
                None
            },
            |service, calls| {
                let attrs = [
                    ur(UrcbAttribute::Reserved),
                    ur(if failure == 2 {
                        UrcbAttribute::ReportId
                    } else {
                        UrcbAttribute::ReportEnabled
                    }),
                    ur(if failure == 0 {
                        UrcbAttribute::Reserved
                    } else {
                        UrcbAttribute::GeneralInterrogation
                    }),
                ];
                let mut storage = [[0; 64]; 3];
                let names = names(ReportClass::Unbuffered, attrs, &mut storage);
                let mut values = [BorrowedData::Boolean(true); 3];
                if failure == 0 {
                    values[2] = BorrowedData::Boolean(false);
                }
                if failure == 1 {
                    values[1] = BorrowedData::Unsigned(1);
                }
                if failure == 2 {
                    values[1] = BorrowedData::VisibleString(b"changed");
                }
                let mut output = [0xa5; 128];
                let request = write(&names, &values);
                if failure == 3 {
                    service.set_context(CallerMmsRcbServiceContext {
                        association: OWNER,
                        now: u64::MAX,
                    });
                }
                assert!(service.handle_service(request, &mut output).is_err());
                assert_eq!(service.runtime().owner(), None);
                assert!(!service.runtime().clock().is_enabled());
                assert_eq!(output, [0xa5; 128]);
                if failure == 1 || failure == 2 {
                    assert_eq!(calls.get(), 0);
                }
            },
        );
    }
}
#[test]
fn command_batch_abort_and_late_failure_do_not_clear_original_change_window() {
    for class in [ReportClass::Unbuffered, ReportClass::Buffered] {
        fixture(true, |model| {
            super::runtime::with_runtime(class, 1, |runtime| {
                runtime.reserve(OWNER).unwrap();
                runtime.enable(OWNER, 0).unwrap();
                super::runtime::stage(runtime, model, 1, [10, 20], None).unwrap();
                let good = [
                    CallerMmsReportCommand::Enable(false),
                    CallerMmsReportCommand::Reserve(false),
                    CallerMmsReportCommand::Reserve(true),
                    CallerMmsReportCommand::Enable(true),
                    CallerMmsReportCommand::GeneralInterrogation(true),
                ];
                drop(runtime.prepare_control(OWNER, &good, 1, 5).unwrap());
                assert!(runtime.clock().is_enabled());
                assert_eq!(runtime.changes().pending_count(), 2);
                let bad = [
                    CallerMmsReportCommand::Enable(false),
                    CallerMmsReportCommand::Reserve(false),
                    CallerMmsReportCommand::Enable(true),
                ];
                assert!(runtime.prepare_control(OWNER, &bad, 1, 5).is_err());
                assert_eq!(runtime.owner(), Some(OWNER));
                assert_eq!(runtime.changes().pending_count(), 2);
                assert!(runtime.prepare_control(OWNER, &good, 1, 4).is_err());
                assert!(runtime.prepare_control(OWNER, &[], 1, 5).is_err());
                runtime
                    .prepare_control(OWNER, &good, 1, 5)
                    .unwrap()
                    .commit();
                assert!(runtime.clock().is_enabled());
                assert_eq!(runtime.owner(), Some(OWNER));
                assert_eq!(
                    runtime.changes().pending_count(),
                    if class == ReportClass::Buffered { 2 } else { 0 }
                );
                assert_eq!(runtime.clock().sequence(), 9);
                assert_eq!(runtime.wake_at(), Some(1));
            });
        });
    }
}
#[test]
fn every_short_read_and_late_read_denial_preserve_output_before_publication() {
    for denied in [false, true] {
        fixture_service(
            ReportClass::Unbuffered,
            denied.then_some(1),
            |service, calls| {
                let mut storage = [[0; 64]; 2];
                let names = names(
                    ReportClass::Unbuffered,
                    [
                        ur(UrcbAttribute::ReportId),
                        ur(UrcbAttribute::ReportEnabled),
                    ],
                    &mut storage,
                );
                let vars =
                    BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&names));
                let results = [
                    BorrowedAccessResult::Success(BorrowedData::VisibleString(b"sample")),
                    BorrowedAccessResult::Success(BorrowedData::Boolean(false)),
                ];
                let mut expected = [0; 256];
                let required = encode_read_response_with_specification_into(
                    129,
                    BorrowedReadResponse {
                        variables: Some(vars),
                        results: BorrowedAccessResults::from_slice(&results),
                    },
                    VariableAccessLimits::default(),
                    &mut expected,
                )
                .unwrap();
                let request = BorrowedServerRequest {
                    invoke_id: 129,
                    value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                        specification_with_result: true,
                        variables: vars,
                    }),
                };
                for capacity in 0..required {
                    let mut output = [0xa5; 256];
                    assert!(
                        service
                            .handle_service(request, &mut output[..capacity])
                            .is_err()
                    );
                    assert_eq!(output, [0xa5; 256]);
                    assert_eq!(calls.get(), 0);
                }
                let mut output = [0xa5; 256];
                let reply = service.handle_service(request, &mut output);
                if denied {
                    assert_eq!(reply, Err(CallerMmsRcbServiceError::Denied(Some(1))));
                    assert_eq!(output, [0xa5; 256]);
                } else {
                    assert_eq!(reply.unwrap(), required);
                    assert_eq!(&output[..required], &expected[..required]);
                }
                assert_eq!(service.runtime().owner(), None);
            },
        );
    }
}
#[test]
fn named_selected_wrong_namespace_and_readonly_writes_are_explicit_refusals() {
    fixture_service(ReportClass::Unbuffered, None, |service, calls| {
        let mut output = [0xa5; 128];
        let named_request = BorrowedServerRequest {
            invoke_id: 1,
            value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                specification_with_result: false,
                variables: BorrowedVariableAccess::VariableListName(
                    ObjectName::AssociationSpecific(b"ds"),
                ),
            }),
        };
        assert_eq!(
            service.handle_service(named_request, &mut output),
            Err(CallerMmsRcbServiceError::Access)
        );
        let vars = [
            BorrowedVariableSpecification {
                name: ObjectName::DomainSpecific {
                    domain_id: b"other",
                    item_id: b"LLN0$RP$r1$RptEna",
                },
                alternate_access: None,
            },
            BorrowedVariableSpecification {
                name: ObjectName::DomainSpecific {
                    domain_id: b"LD",
                    item_id: b"LLN0$RP$r1$RptEna",
                },
                alternate_access: Some(BorrowedAlternateAccess::Selection(
                    AlternateAccessStep::Index(0),
                )),
            },
        ];
        for var in vars {
            let variables = [var];
            let request = BorrowedServerRequest {
                invoke_id: 1,
                value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                    specification_with_result: false,
                    variables: BorrowedVariableAccess::ListOfVariables(
                        BorrowedVariables::from_slice(&variables),
                    ),
                }),
            };
            assert_eq!(
                service.handle_service(request, &mut output),
                Err(CallerMmsRcbServiceError::Access)
            );
        }
        let mut storage = [[0; 64]; 1];
        let names = names(
            ReportClass::Unbuffered,
            [ur(UrcbAttribute::SequenceNumber)],
            &mut storage,
        );
        assert!(matches!(
            service.handle_service(write(&names, &[BorrowedData::Unsigned(0)]), &mut output),
            Err(CallerMmsRcbServiceError::Scalar(CallerRcbError::ReadOnly))
        ));
        assert_eq!(calls.get(), 0);
        assert_eq!(output, [0xa5; 128]);
        assert_eq!(service.runtime().owner(), None);
    });
}
#[test]
fn paired_negative_preflight_blocks_callbacks_and_reports_original_invoke_after_denial() {
    fixture_service(ReportClass::Unbuffered, Some(1), |service, calls| {
        let mut storage = [[0; 64]; 2];
        let names = names(
            ReportClass::Unbuffered,
            [
                ur(UrcbAttribute::Reserved),
                ur(UrcbAttribute::ReportEnabled),
            ],
            &mut storage,
        );
        let values = [BorrowedData::Boolean(true); 2];
        let request = write(&names, &values);
        let BorrowedMmsRequest::Write(request) = request.value else {
            panic!()
        };
        let mut input = [0; 256];
        let length = encode_write_request_into(129, request, &mut input).unwrap();
        let classes = [
            ErrorClass { class: 7, value: 3 },
            ErrorClass {
                class: 3,
                value: i64::MAX,
            },
        ];
        let mut mapper = |_: BorrowedServerRequest<'_>, _: &CallerMmsRcbServiceError| Some(0);
        let limits = service.service_limits();
        let mut expected = [0; 128];
        let maximum = encode_confirmed_error_into(
            ConfirmedErrorPdu {
                invoke_id: 129,
                modifier_position: None,
                service_error: ServiceError {
                    error_class: classes[1],
                    additional_code: None,
                    additional_description: None,
                    service_specific_information: None,
                },
            },
            ErrorPduLimits::default(),
            &mut expected,
        )
        .unwrap();
        for capacity in 0..maximum {
            let mut responder =
                CallerMmsErrorResponder::new(service, &mut mapper, &classes, limits).unwrap();
            let mut output = [0xa5; 128];
            assert!(
                responder
                    .adapter()
                    .handle_pdu(&input[..length], &mut output[..capacity])
                    .is_err()
            );
            assert_eq!(calls.get(), 0);
            assert_eq!(output, [0xa5; 128]);
        }
        let mut responder =
            CallerMmsErrorResponder::new(service, &mut mapper, &classes, limits).unwrap();
        let mut output = [0xa5; 128];
        let n = responder
            .adapter()
            .handle_pdu(&input[..length], &mut output)
            .unwrap();
        let negative = decode_confirmed_error(&output[..n]).unwrap();
        assert_eq!(negative.invoke_id, 129);
        assert_eq!(negative.service_error.error_class, classes[0]);
        assert_eq!(service.runtime().owner(), None);
        assert_eq!(calls.get(), 3);
    });
}
