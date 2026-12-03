//! Reference facade against the original protected server, with fragmented device polling.
use super::*;
use openiec61850_mms::variable_access::information_report::*;
use openiec61850_mms::{
    CallerIedClient,
    caller_ied::CallerIedClientError,
    data::*,
    data_reference::*,
    variable_access::{type_description::TypeLimits, *},
};

struct Permit;

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One complete caller-buffer association proves detached two-segment reporting and unchanged concurrent operation deadlines"
)]
fn assembled_reports_outlive_client_and_preserve_unrelated_outgoing_deadlines() {
    use openiec61850_mms::caller_ied::report::*;
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut operations = [MmsOperationSlot::EMPTY; 1];
    let typed = BorrowedMmsClient::new_with_invoke_sequence(
        left,
        &mut operations,
        CallerMmsInvokeSequence::new(7),
    )
    .unwrap();
    let mut retained = [[0xa5; 128]; 2];
    let mut segment_slots = retained
        .each_mut()
        .map(|bytes| CallerReportSegmentSlot::new(bytes));
    let mut indices = [CallerReportMemberSlot::EMPTY; 3];
    let mut assembler = CallerReportAssembler::new(
        &mut segment_slots,
        &mut indices,
        ReportClass::Unbuffered,
        CallerReportAssemblyLimits {
            envelope: InformationReportLimits {
                max_pdu_size: 128,
                ..InformationReportLimits::default()
            },
            max_segments: 2,
            max_segment_bytes: 128,
            max_total_bytes: 256,
            max_members: 3,
        },
    )
    .unwrap();
    {
        let mut item = [];
        let mut client =
            CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
        client.identify::<Infallible>(50).unwrap();
        drop(drain_acse(client.mms_mut().acse_mut(), 1));
        for (subsequence, index) in [(0, 2), (1, 0)] {
            let inclusion = [0x80 >> index];
            let ok = BorrowedAccessResult::Success;
            let fields = [
                ok(BorrowedData::VisibleString(b"events")),
                ok(BorrowedData::BitString(openiec61850_mms::BitString {
                    unused_bits: 6,
                    bytes: &[0x50, 0x40],
                })),
                ok(BorrowedData::Unsigned(255)),
                ok(BorrowedData::Unsigned(subsequence)),
                ok(BorrowedData::Boolean(subsequence == 0)),
                ok(BorrowedData::BitString(openiec61850_mms::BitString {
                    unused_bits: 5,
                    bytes: &inclusion,
                })),
                ok(BorrowedData::Integer(i64::from(index))),
                ok(BorrowedData::BitString(openiec61850_mms::BitString {
                    unused_bits: 2,
                    bytes: &[0x04],
                })),
            ];
            let mut output = [0; 128];
            let length = encode_information_report_into(
                BorrowedInformationReport {
                    variables: BorrowedVariableAccess::VariableListName(ObjectName::VmdSpecific(
                        b"RPT",
                    )),
                    results: BorrowedAccessResults::from_slice(&fields),
                },
                InformationReportLimits::default(),
                &mut output,
            )
            .unwrap();
            right.queue_data::<Infallible>(&output[..length]).unwrap();
            let mut wire = drain(&mut right, 1);
            while wire.offset + 1 < wire.bytes.len() {
                assert!(
                    client
                        .poll_next(&mut wire, context())
                        .unwrap()
                        .event
                        .is_none()
                );
            }
            assert!(matches!(
                client.poll_next(&mut wire, context()).unwrap().event,
                Some(BorrowedMmsEvent::Data(_))
            ));
            assert_eq!(
                client
                    .accept_report_into::<Infallible>(&mut assembler)
                    .unwrap(),
                if subsequence == 0 {
                    CallerReportAssemblyState::Partial
                } else {
                    CallerReportAssemblyState::Complete
                }
            );
            assert_eq!(assembler.complete().is_some(), subsequence == 1);
            output.fill(0x55);
            assert_eq!(
                client.mms().pending_operation(7),
                Some(MmsOperation::Identify)
            );
            assert_eq!(client.mms().invoke_sequence().unwrap().next_id(), Some(8));
        }
        let mut expired = [0];
        assert_eq!(
            client
                .mms_mut()
                .expire_into::<Infallible>(50, &mut expired)
                .unwrap(),
            1
        );
        assert_eq!(expired, [7]);
    }
    let complete = assembler.complete().unwrap();
    assert_eq!(complete.members().len(), 2);
    assert_eq!(
        complete.member(0).unwrap().value,
        BorrowedAccessResult::Success(BorrowedData::Integer(0))
    );
    assert_eq!(
        complete.member(2).unwrap().value,
        BorrowedAccessResult::Success(BorrowedData::Integer(2))
    );
    assert!(complete.contains_general_interrogation());
}
impl CallerMmsAccessPolicy for Permit {
    fn authorize_named_list(&mut self, request: CallerMmsNamedListAccess<'_>) -> bool {
        assert_eq!(request.association, 7);
        true
    }
    fn authorize_batch(&mut self, _: CallerMmsAccessBatch<'_>) -> bool {
        true
    }
    fn authorize_member(&mut self, _: CallerMmsAccessRequest<'_>) -> bool {
        true
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep the complete atomic scenario and its ordering checks together"
)]
fn unsolicited_iec_reports_leave_original_outgoing_operation_and_fences_unchanged() {
    use openiec61850_mms::caller_ied::report::*;
    use openiec61850_mms::variable_access::information_report::InformationReportLimits;
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 1];
    let typed = BorrowedMmsClient::new_with_invoke_sequence(
        left,
        &mut slots,
        CallerMmsInvokeSequence::new(7),
    )
    .unwrap();
    let mut workspace = [];
    let mut client =
        CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut workspace);
    client.identify::<Infallible>(50).unwrap();
    drop(drain_acse(client.mms_mut().acse_mut(), 1));
    let original = *b"\xa3\x29\xa0\x27\xa1\x05\x80\x03RPT\xa0\x1e\x8a\x07Events2\x84\x03\x06\x00\x00\x84\x02\x04\xf0\x83\x01\x00\x83\x01\x00\x83\x01\x00\x83\x01\x00";
    let mut retained = [0xa5; 128];
    let mut segment_slots = [CallerReportSegmentSlot::new(&mut retained)];
    let mut indices = [CallerReportMemberSlot::EMPTY; 4];
    let assembler = CallerReportAssembler::new(
        &mut segment_slots,
        &mut indices,
        ReportClass::Unbuffered,
        CallerReportAssemblyLimits {
            envelope: InformationReportLimits {
                max_pdu_size: 128,
                ..InformationReportLimits::default()
            },
            max_segments: 1,
            max_segment_bytes: 128,
            max_total_bytes: 128,
            max_members: 4,
        },
    )
    .unwrap();
    let mut id = [0xa5; 129];
    let mut set = [0xa5; 129];
    let tracker = CallerReportTracker::new(&mut id, &mut set).unwrap();
    let mut stream = CallerReportStream::new(
        assembler,
        tracker,
        CallerReportBinding {
            report_id: "Events2",
            data_set: None,
            configuration_revision: None,
            member_count: Some(4),
        },
        99,
    )
    .unwrap();
    let mut queued_bytes = [0xa5; 128];
    let mut queued_segments = [CallerReportSegmentSlot::new(&mut queued_bytes)];
    let mut queued_indices = [CallerReportMemberSlot::EMPTY; 4];
    let queued_assembler = CallerReportAssembler::new(
        &mut queued_segments,
        &mut queued_indices,
        ReportClass::Unbuffered,
        CallerReportAssemblyLimits {
            envelope: InformationReportLimits {
                max_pdu_size: 128,
                ..InformationReportLimits::default()
            },
            max_segments: 1,
            max_segment_bytes: 128,
            max_total_bytes: 128,
            max_members: 4,
        },
    )
    .unwrap();
    let mut queued_slots = [CallerReportQueueSlot::new(queued_assembler)];
    let mut queued_id = [0xa5; 129];
    let mut queued_set = [0xa5; 129];
    let queued_tracker = CallerReportTracker::new(&mut queued_id, &mut queued_set).unwrap();
    let queue = CallerReportQueue::new(
        &mut queued_slots,
        1,
        queued_tracker,
        stream.binding(),
        99,
        128,
    )
    .unwrap();
    let mut queues = [queue];
    let mut router = CallerReportRouter::new(&mut queues, 1, 99).unwrap();
    for malformed in [false, true] {
        let mut bytes = original;
        if malformed {
            bytes[8] = b'X';
        }
        right.queue_data::<Infallible>(&bytes).unwrap();
        let mut wire = drain(&mut right, 1);
        while wire.offset + 1 < wire.bytes.len() {
            assert!(
                client
                    .poll_next(&mut wire, context())
                    .unwrap()
                    .event
                    .is_none()
            );
        }
        assert!(matches!(
            client.poll_next(&mut wire, context()).unwrap().event,
            Some(BorrowedMmsEvent::Data(_))
        ));
        let report = client.accept_report::<Infallible>(
            openiec61850_mms::variable_access::information_report::InformationReportLimits::default(
            ),
            ReportClass::Unbuffered,
            4,
        );
        if malformed {
            assert!(matches!(
                report,
                Err(CallerIedClientError::Report(ReportError::Malformed))
            ));
        } else {
            let report = report.unwrap();
            assert_eq!(report.report_id, "Events2");
            assert_eq!(report.members().len(), 4);
            assert!(report.members().all(|m| m.value == BorrowedAccessResult::Success(BorrowedData::Boolean(false))));
            assert!(matches!(
                client.accept_report::<Infallible>(openiec61850_mms::variable_access::information_report::InformationReportLimits::default(), ReportClass::Unbuffered, 3),
                Err(CallerIedClientError::Report(ReportError::Limit))
            ));
        }
        if malformed {
            assert!(
                client
                    .accept_report_stream::<Infallible>(99, &mut stream)
                    .is_err()
            );
        } else {
            assert!(
                client
                    .accept_report_stream::<Infallible>(98, &mut stream)
                    .is_err()
            );
            assert_eq!(stream.state(), CallerReportAssemblyState::Empty);
            assert_eq!(
                client
                    .accept_report_stream::<Infallible>(99, &mut stream)
                    .unwrap(),
                CallerReportDelivery::Complete(ReportContinuity::Initial)
            );
            assert_eq!(stream.complete().unwrap().members().len(), 4);
            stream.release();
            assert_eq!(
                client
                    .accept_report_router::<Infallible>(99, &mut router)
                    .unwrap(),
                CallerReportRoute {
                    stream: 0,
                    delivery: CallerReportDelivery::Complete(ReportContinuity::Initial)
                }
            );
            assert_eq!(
                router.queue(0).unwrap().front().unwrap().1.members().len(),
                4
            );
            assert!(
                client
                    .accept_report_router::<Infallible>(99, &mut router)
                    .is_err()
            );
            assert!(router.queue_mut(0).unwrap().pop_front());
            assert_eq!(
                client.accept_report_router_with_deadline::<Infallible>(99, &mut router, 10, 10),
                Err(CallerIedClientError::Report(ReportError::Discontinuity))
            );
            assert_eq!(
                client
                    .accept_report_router_with_deadline::<Infallible>(99, &mut router, 10, 20)
                    .unwrap()
                    .stream,
                0
            );
            assert!(router.queue_mut(0).unwrap().pop_front());
        }
        assert_eq!(
            client.mms().pending_operation(7),
            Some(MmsOperation::Identify)
        );
        assert_eq!(client.mms().invoke_sequence().unwrap().next_id(), Some(8));
    }
    let mut expired = [0];
    assert_eq!(
        client
            .mms_mut()
            .expire_into::<Infallible>(50, &mut expired)
            .unwrap(),
        1
    );
    assert_eq!(expired, [7]);
}
impl CallerNamedListManagementPolicy for Permit {
    fn authorize_attributes(&mut self, request: CallerNamedListAttributesAccess<'_>) -> bool {
        assert_eq!(request.association, 7);
        true
    }
    fn authorize_define(&mut self, request: CallerNamedListDefineAccess<'_>) -> bool {
        assert_eq!(request.association, 7);
        true
    }
    fn authorize_delete(&mut self, request: CallerNamedListDeleteAccess<'_>) -> bool {
        assert_eq!(request.association, 7);
        true
    }
    fn authorize_delete_match(&mut self, _: CallerNamedListDeleteMatch<'_>) -> bool {
        true
    }
}
fn exchange<'a, H: CallerMmsServiceHandler>(
    client: &'a mut CallerIedClient<'_, '_, '_, '_>,
    server: &mut BorrowedMmsRunner<'_, '_>,
    adapter: &mut CallerMmsServiceAdapter<'_, H>,
) -> BorrowedMmsResponse<'a>
where
    H::Error: core::fmt::Debug,
{
    let mut wire = drain_acse(client.mms_mut().acse_mut(), 1);
    assert!(matches!(
        event(server, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    server
        .dispatch_received_pdu::<Infallible, _>(&mut [0; 512], adapter)
        .unwrap();
    let mut wire = drain(server, 1);
    while wire.offset + 1 < wire.bytes.len() {
        assert!(
            client
                .poll_next(&mut wire, context())
                .unwrap()
                .event
                .is_none()
        );
    }
    assert!(matches!(
        client.poll_next(&mut wire, context()).unwrap().event,
        Some(BorrowedMmsEvent::Data(_))
    ));
    client
        .accept_response::<Infallible>(1, MmsResponseLimits::default())
        .unwrap()
}
fn expect_values(response: BorrowedMmsResponse<'_>, id: u32, expected: &[i64]) {
    assert_eq!(response.invoke_id, id);
    let BorrowedMmsResponseValue::Read(results) = response.value else {
        panic!()
    };
    assert_eq!(results.len(), expected.len());
    for (result, expected) in results.iter().zip(expected) {
        assert_eq!(
            result,
            BorrowedAccessResult::Success(BorrowedData::Integer(*expected))
        );
    }
}
fn expect_write(response: BorrowedMmsResponse<'_>, id: u32, count: usize) {
    assert_eq!(response.invoke_id, id);
    let BorrowedMmsResponseValue::Write(results) = response.value else {
        panic!()
    };
    assert_eq!(results.len(), count);
    assert!(results.iter().all(|r| r == WriteResult::Success));
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One original association checks the complete reference/data-set lifecycle and workspace reuse against protected runtime storage"
)]
fn references_selections_and_both_data_set_scopes_share_original_association() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut operations = [MmsOperationSlot::EMPTY; 2];
    let typed = BorrowedMmsClient::new_with_invoke_sequence(
        left,
        &mut operations,
        CallerMmsInvokeSequence::new(7),
    )
    .unwrap();
    let mut reference_item = [0xa5; 64];
    let mut client =
        CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut reference_item);
    let scalar = ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: b"LLN0$ST$Mod$stVal",
    };
    let array = ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: b"MMXU1$MX$A",
    };
    let mut scalar_bytes = [0x85, 1, 1, 0xa5];
    let values = [BorrowedData::Integer(1), BorrowedData::Integer(2)];
    let mut array_bytes = [0xa5; 32];
    let array_len = encode_data_into(
        BorrowedData::Array(BorrowedDataValues::from_slice(&values)),
        &mut array_bytes,
    )
    .unwrap();
    let mut rows = [
        CallerMmsVariable::new(
            scalar,
            CallerMmsValue::attach(
                &mut scalar_bytes,
                3,
                None,
                DataLimits::default(),
                TypeLimits::default(),
            )
            .unwrap(),
            true,
        ),
        CallerMmsVariable::new(
            array,
            CallerMmsValue::attach(
                &mut array_bytes,
                array_len,
                None,
                DataLimits::default(),
                TypeLimits::default(),
            )
            .unwrap(),
            true,
        ),
    ];
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let mut definition = [0xa5; 128];
    let mut list_slots = [CallerNamedListSlot::new(&mut definition)];
    let mut lists =
        CallerNamedListRegistry::attach(&mut list_slots, CallerNamedListLimits::default()).unwrap();
    let mut candidates = [[0xa5; 64]; 2];
    let mut scratch = candidates
        .each_mut()
        .map(|bytes| CallerMmsWriteBuffer::new(bytes));
    let mut results = [WriteResult::Failure(3); 2];
    let mut policy = Permit;
    let mut services = CallerMmsLocalDataServices::new(
        &mut model,
        &mut lists,
        7,
        &mut policy,
        CallerMmsDataServiceBuffers {
            write_scratch: &mut scratch,
            write_results: &mut results,
        },
        CallerMmsDataServiceLimits::default(),
    )
    .unwrap();
    let mut adapter = services.adapter();
    let st = "ST".parse().unwrap();
    let mx = "MX".parse().unwrap();
    let id = client
        .read_value::<Infallible>("LD0/LLN0.Mod.stVal", st, 50)
        .unwrap();
    expect_values(exchange(&mut client, &mut right, &mut adapter), id, &[1]);
    let id = client
        .write_value::<Infallible>("LD0/LLN0.Mod.stVal", st, BorrowedData::Integer(9), 50)
        .unwrap();
    expect_write(exchange(&mut client, &mut right, &mut adapter), id, 1);
    let selection = Some(BorrowedAlternateAccess::Selection(
        AlternateAccessStep::Index(1),
    ));
    let id = client
        .read_selected::<Infallible>("LD0/MMXU1.A", mx, selection, 50)
        .unwrap();
    expect_values(exchange(&mut client, &mut right, &mut adapter), id, &[2]);
    let id = client
        .write_selected::<Infallible>("LD0/MMXU1.A", mx, selection, BorrowedData::Integer(6), 50)
        .unwrap();
    expect_write(exchange(&mut client, &mut right, &mut adapter), id, 1);
    let members = [
        BorrowedVariableSpecification {
            name: scalar,
            alternate_access: None,
        },
        BorrowedVariableSpecification {
            name: array,
            alternate_access: selection,
        },
    ];
    let variables = BorrowedVariables::from_slice(&members);
    let id = client
        .read_values::<Infallible>(variables, true, 50)
        .unwrap();
    let response = exchange(&mut client, &mut right, &mut adapter);
    assert_eq!(
        response.read_specification,
        Some(BorrowedVariableAccess::ListOfVariables(variables))
    );
    expect_values(response, id, &[9, 6]);
    let values = [BorrowedData::Integer(10), BorrowedData::Integer(7)];
    let id = client
        .write_values::<Infallible>(variables, BorrowedDataValues::from_slice(&values), 50)
        .unwrap();
    expect_write(exchange(&mut client, &mut right, &mut adapter), id, 2);
    for reference in ["LD0/LLN0.events", "@events"] {
        let id = client
            .create_data_set::<Infallible>(reference, variables, 50)
            .unwrap();
        let response = exchange(&mut client, &mut right, &mut adapter);
        assert_eq!(response.invoke_id, id);
        assert_eq!(
            response.value,
            BorrowedMmsResponseValue::DefinedNamedVariableList
        );
        let id = client
            .data_set_attributes::<Infallible>(reference, 50)
            .unwrap();
        let response = exchange(&mut client, &mut right, &mut adapter);
        assert_eq!(response.invoke_id, id);
        let BorrowedMmsResponseValue::NamedVariableListAttributes(attributes) = response.value
        else {
            panic!()
        };
        assert!(attributes.deletable);
        assert_eq!(attributes.variables, variables);
        let id = client
            .read_data_set::<Infallible>(reference, true, 50)
            .unwrap();
        expect_values(
            exchange(&mut client, &mut right, &mut adapter),
            id,
            &[10, 7],
        );
        let values = [BorrowedData::Integer(11), BorrowedData::Integer(8)];
        let id = client
            .write_data_set::<Infallible>(reference, BorrowedDataValues::from_slice(&values), 50)
            .unwrap();
        expect_write(exchange(&mut client, &mut right, &mut adapter), id, 2);
        let id = client.delete_data_set::<Infallible>(reference, 50).unwrap();
        let response = exchange(&mut client, &mut right, &mut adapter);
        assert_eq!(response.invoke_id, id);
        assert_eq!(
            response.value,
            BorrowedMmsResponseValue::DeletedNamedVariableList(DeleteNamedVariableListResponse {
                number_matched: 1,
                number_deleted: 1
            })
        );
        let values = [BorrowedData::Integer(10), BorrowedData::Integer(7)];
        let id = client
            .write_values::<Infallible>(variables, BorrowedDataValues::from_slice(&values), 50)
            .unwrap();
        expect_write(exchange(&mut client, &mut right, &mut adapter), id, 2);
    }
    assert_eq!(client.mms().pending_count(), 0);
    assert_eq!(client.mms().phase(), MmsPhase::Associated);
    let (typed, workspace) = client.into_parts();
    assert!(workspace[20..].iter().all(|b| *b == 0xa5));
    assert!(typed.invoke_sequence().unwrap().next_id().unwrap() > 7);
}

#[test]
fn failed_admission_and_facade_detachment_preserve_ids_deadlines_and_pending_work() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut operations = [MmsOperationSlot::EMPTY; 1];
    let typed = BorrowedMmsClient::new_with_invoke_sequence(
        left,
        &mut operations,
        CallerMmsInvokeSequence::new(127),
    )
    .unwrap();
    let mut workspace = [0xa5; 8];
    let mut client =
        CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut workspace);
    let st = "ST".parse().unwrap();
    assert_eq!(
        client.read_value::<Infallible>("LD/LN..DO", st, 50),
        Err(CallerIedClientError::Reference(
            ReferenceSliceError::Reference(ReferenceError::InvalidSyntax)
        ))
    );
    assert!(matches!(
        client.read_value::<Infallible>("LD0/LLN0.Mod.stVal", st, 50),
        Err(CallerIedClientError::Reference(
            ReferenceSliceError::BufferTooSmall { .. }
        ))
    ));
    assert_eq!(client.mms().invoke_sequence().unwrap().next_id(), Some(127));
    assert_eq!(client.identify::<Infallible>(50).unwrap(), 127);
    assert_eq!(
        client.status::<Infallible>(false, 100),
        Err(CallerIedClientError::Mms(
            TypedMmsClientError::OperationLimit(1)
        ))
    );
    assert_eq!(client.mms().invoke_sequence().unwrap().next_id(), Some(128));
    drop(drain_acse(client.mms_mut().acse_mut(), 1));
    let (typed, workspace) = client.into_parts();
    assert_eq!(workspace, [0xa5; 8]);
    let mut client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), workspace);
    assert_eq!(
        client.mms().pending_operation(127),
        Some(MmsOperation::Identify)
    );
    assert_eq!(
        client
            .mms_mut()
            .expire_into::<Infallible>(49, &mut [])
            .unwrap(),
        0
    );
    assert!(
        client
            .mms_mut()
            .expire_into::<Infallible>(50, &mut [])
            .is_err()
    );
    assert_eq!(client.mms().pending_count(), 1);
    let mut expired = [0];
    assert_eq!(
        client
            .mms_mut()
            .expire_into::<Infallible>(50, &mut expired)
            .unwrap(),
        1
    );
    assert_eq!(expired, [127]);
    assert_eq!(client.status::<Infallible>(true, 100).unwrap(), 128);
    let mut wire = drain_acse(client.mms_mut().acse_mut(), 1);
    let BorrowedMmsEvent::Data(data) = event(&mut right, &mut wire) else {
        panic!()
    };
    assert_eq!(
        openiec61850_mms::services::decode_status_request(data).unwrap(),
        (128, true)
    );
    client.mms_mut().cancel::<Infallible>(128).unwrap();
    assert_eq!(client.mms().invoke_sequence().unwrap().next_id(), Some(129));
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep the complete atomic scenario and its ordering checks together"
)]
fn caller_rcb_requests_share_original_association_and_reject_before_id_admission() {
    use openiec61850_mms::caller_ied::{rcb::*, report::ReportClass};
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut operations = [MmsOperationSlot::EMPTY; 2];
    let typed = BorrowedMmsClient::new_with_invoke_sequence(
        left,
        &mut operations,
        CallerMmsInvokeSequence::new(7),
    )
    .unwrap();
    let mut item = [0xa5; 64];
    let mut client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
    let reference =
        CallerRcbReference::new("LD0", "LLN0", "events", ReportClass::Unbuffered).unwrap();
    assert!(
        client
            .read_report_control::<Infallible>(
                reference,
                CallerRcbAttribute::Buffered(BrcbAttribute::EntryId),
                50
            )
            .is_err()
    );
    let readonly = CallerRcbValue::read(
        CallerRcbAttribute::Unbuffered(UrcbAttribute::ConfigurationRevision),
        BorrowedData::Unsigned(1),
    )
    .unwrap();
    assert!(
        client
            .write_report_control::<Infallible>(reference, readonly, 50)
            .is_err()
    );
    assert_eq!(client.mms().invoke_sequence().unwrap().next_id(), Some(7));
    let id = client
        .read_report_control::<Infallible>(
            reference,
            CallerRcbAttribute::Unbuffered(UrcbAttribute::ReportEnabled),
            50,
        )
        .unwrap();
    assert_eq!(id, 7);
    let mut wire = drain_acse(client.mms_mut().acse_mut(), 1);
    let BorrowedMmsEvent::Data(data) = event(&mut right, &mut wire) else {
        panic!()
    };
    let (invoke, request) = decode_read_request_borrowed(data).unwrap();
    assert_eq!(invoke, 7);
    let BorrowedVariableAccess::ListOfVariables(variables) = request.variables else {
        panic!()
    };
    assert_eq!(
        variables.iter().next().unwrap().name,
        ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"LLN0$RP$events$RptEna"
        }
    );
    let value = CallerRcbValue::write(
        CallerRcbAttribute::Unbuffered(UrcbAttribute::GeneralInterrogation),
        BorrowedData::Boolean(true),
    )
    .unwrap();
    assert_eq!(
        client
            .write_report_control::<Infallible>(reference, value, 50)
            .unwrap(),
        8
    );
    let mut wire = drain_acse(client.mms_mut().acse_mut(), 1);
    let BorrowedMmsEvent::Data(data) = event(&mut right, &mut wire) else {
        panic!()
    };
    let (invoke, request) = decode_write_request_borrowed(data).unwrap();
    assert_eq!(invoke, 8);
    let BorrowedVariableAccess::ListOfVariables(variables) = request.variables else {
        panic!()
    };
    assert_eq!(
        variables.iter().next().unwrap().name,
        ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"LLN0$RP$events$GI"
        }
    );
    assert_eq!(
        request.values.iter().next(),
        Some(BorrowedData::Boolean(true))
    );
    assert_eq!(
        client.mms().pending_operation(7),
        Some(MmsOperation::Read {
            expected_count: Some(1)
        })
    );
    assert_eq!(
        client.mms().pending_operation(8),
        Some(MmsOperation::Write { expected_count: 1 })
    );
    assert_eq!(client.mms().invoke_sequence().unwrap().next_id(), Some(9));
}

#[test]
fn caller_rcb_rejects_wrong_id_or_extra_scalar_results_before_retiring_original_id() {
    use openiec61850_mms::caller_ied::{rcb::*, report::ReportClass};
    for mode in 0..3 {
        let writing = mode == 1;
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut operations = [MmsOperationSlot::EMPTY; 1];
        let typed = BorrowedMmsClient::new_with_invoke_sequence(
            left,
            &mut operations,
            CallerMmsInvokeSequence::new(7),
        )
        .unwrap();
        let mut item = [0; 64];
        let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
        let reference =
            CallerRcbReference::new("LD0", "LLN0", "events", ReportClass::Unbuffered).unwrap();
        let mut session =
            CallerUrcbSubscription::new(client, reference, urcb_config(), 50).unwrap();
        if writing {
            urcb_step(&mut session, &mut right, false).unwrap();
            urcb_step(&mut session, &mut right, false).unwrap();
        }
        let id = session.advance::<Infallible>(1).unwrap().unwrap();
        let mut capture = SubscriptionTransmit(Wire {
            chunk: 1,
            ..Default::default()
        });
        loop {
            let turn = session.poll_next(&mut capture, context()).unwrap();
            if turn.io.transmit == TpktTransmitStatus::Idle {
                break;
            }
        }
        assert!(matches!(
            event(&mut right, &mut capture.0),
            BorrowedMmsEvent::Data(_)
        ));
        let mut reply = [0; 256];
        let n = if writing {
            encode_write_response_into(id, &[WriteResult::Success; 2], &mut reply).unwrap()
        } else {
            let values = [BorrowedAccessResult::Success(BorrowedData::Boolean(false)); 2];
            encode_read_response_into(
                id + u32::from(mode == 2),
                BorrowedAccessResults::from_slice(&values[..if mode == 2 { 1 } else { 2 }]),
                &mut reply,
            )
            .unwrap()
        };
        right.queue_data::<Infallible>(&reply[..n]).unwrap();
        let mut wire = drain(&mut right, 1);
        loop {
            if let Some(event) = session.poll_next(&mut wire, context()).unwrap().event {
                assert!(matches!(event, BorrowedMmsEvent::Data(_)));
                break;
            }
        }
        assert_eq!(
            session.accept_response::<Infallible>(1, MmsResponseLimits::default()),
            Err(CallerRcbLifecycleError::Response)
        );
        assert_eq!(
            (session.phase(), session.pending()),
            (CallerRcbPhase::Failed, Some(id))
        );
        assert!(session.client().mms().pending_operation(id).is_some());
        assert_eq!(session.lease_possible(), writing);
        session.cancel::<Infallible>().unwrap();
        assert_eq!(session.pending(), None);
        assert_eq!(session.client().mms().pending_count(), 0);
        let (_, recovery) = session.into_recovery();
        assert_eq!(
            (recovery.lease_possible, recovery.mutation_possible),
            (writing, writing)
        );
    }
}

fn urcb_config() -> openiec61850_mms::caller_ied::rcb::CallerUrcbConfig<'static> {
    use openiec61850_mms::caller_ied::rcb::*;
    CallerUrcbConfig {
        report_id: "events",
        data_set: "LD0/LLN0$events",
        options: ReportOptions::from_wire([0x58, 0x80]).unwrap(),
        triggers: TriggerOptions::from_wire(0x44).unwrap(),
        buffer_time: 10,
        integrity_period: 1000,
    }
}
#[allow(
    clippy::too_many_lines,
    reason = "Keep the complete atomic scenario and its ordering checks together"
)]
fn urcb_step(
    session: &mut openiec61850_mms::caller_ied::rcb::CallerUrcbSubscription<'_, '_, '_, '_, '_>,
    server: &mut BorrowedMmsRunner<'_, '_>,
    failure: bool,
) -> Result<
    openiec61850_mms::caller_ied::rcb::CallerUrcbPhase,
    openiec61850_mms::caller_ied::rcb::CallerUrcbError<Infallible>,
> {
    use openiec61850_mms::caller_ied::rcb::*;
    let phase = session.phase();
    let id = session.advance::<Infallible>(1).unwrap().unwrap();
    let mut capture = SubscriptionTransmit(Wire {
        chunk: 1,
        ..Default::default()
    });
    loop {
        let turn = session.poll_next(&mut capture, context()).unwrap();
        assert!(turn.event.is_none());
        if turn.io.transmit == TpktTransmitStatus::Idle {
            break;
        }
    }
    let BorrowedMmsEvent::Data(data) = event(server, &mut capture.0) else {
        panic!()
    };
    let mut reply = [0u8; 256];
    let length = if matches!(
        phase,
        CallerUrcbPhase::ReadEnabled | CallerUrcbPhase::ReadReserved
    ) {
        let (invoke, request) = decode_read_request_borrowed(data).unwrap();
        assert_eq!(invoke, id);
        let BorrowedVariableAccess::ListOfVariables(variables) = request.variables else {
            panic!()
        };
        let item = if phase == CallerUrcbPhase::ReadEnabled {
            &b"LLN0$RP$events$RptEna"[..]
        } else {
            &b"LLN0$RP$events$Resv"[..]
        };
        assert_eq!(
            variables.iter().next().unwrap().name,
            ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: item
            }
        );
        encode_read_response_into(
            id,
            BorrowedAccessResults::from_slice(&[BorrowedAccessResult::Success(
                BorrowedData::Boolean(failure),
            )]),
            &mut reply,
        )
        .unwrap()
    } else {
        let (invoke, request) = decode_write_request_borrowed(data).unwrap();
        assert_eq!(invoke, id);
        assert_eq!(request.values.iter().len(), 1);
        let BorrowedVariableAccess::ListOfVariables(variables) = request.variables else {
            panic!()
        };
        let options = urcb_config().options.wire_bytes();
        let triggers = [urcb_config().triggers.wire_byte()];
        let (suffix, expected) = match phase {
            CallerUrcbPhase::Reserve => ("Resv", BorrowedData::Boolean(true)),
            CallerUrcbPhase::DataSet => (
                "DatSet",
                BorrowedData::VisibleString(urcb_config().data_set.as_bytes()),
            ),
            CallerUrcbPhase::ReportId => (
                "RptID",
                BorrowedData::VisibleString(urcb_config().report_id.as_bytes()),
            ),
            CallerUrcbPhase::Options => (
                "OptFlds",
                BorrowedData::BitString(openiec61850_mms::BitString {
                    unused_bits: 6,
                    bytes: &options,
                }),
            ),
            CallerUrcbPhase::Triggers => (
                "TrgOps",
                BorrowedData::BitString(openiec61850_mms::BitString {
                    unused_bits: 2,
                    bytes: &triggers,
                }),
            ),
            CallerUrcbPhase::BufferTime => ("BufTm", BorrowedData::Unsigned(10)),
            CallerUrcbPhase::IntegrityPeriod => ("IntgPd", BorrowedData::Unsigned(1000)),
            CallerUrcbPhase::Enable => ("RptEna", BorrowedData::Boolean(true)),
            CallerUrcbPhase::GeneralInterrogation => ("GI", BorrowedData::Boolean(true)),
            CallerUrcbPhase::Disable => ("RptEna", BorrowedData::Boolean(false)),
            CallerUrcbPhase::Release => ("Resv", BorrowedData::Boolean(false)),
            _ => panic!(),
        };
        let mapped = format!("LLN0$RP$events${suffix}");
        assert_eq!(
            variables.iter().next().unwrap().name,
            ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: mapped.as_bytes()
            }
        );
        assert_eq!(request.values.iter().next(), Some(expected));
        encode_write_response_into(
            id,
            &[if failure {
                WriteResult::Failure(3)
            } else {
                WriteResult::Success
            }],
            &mut reply,
        )
        .unwrap()
    };
    server.queue_data::<Infallible>(&reply[..length]).unwrap();
    let mut wire = drain(server, 1);
    loop {
        if let Some(event) = session.poll_next(&mut wire, context()).unwrap().event {
            assert!(matches!(event, BorrowedMmsEvent::Data(_)));
            break;
        }
    }
    session.accept_response::<Infallible>(1, MmsResponseLimits::default())
}
#[test]
fn caller_urcb_subscription_acknowledges_every_step_gi_and_cleanup_on_original_client() {
    use openiec61850_mms::caller_ied::{rcb::*, report::ReportClass};
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut operations = [MmsOperationSlot::EMPTY; 1];
    let typed = BorrowedMmsClient::new_with_invoke_sequence(
        left,
        &mut operations,
        CallerMmsInvokeSequence::new(7),
    )
    .unwrap();
    let mut item = [0xa5; 64];
    let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
    let reference =
        CallerRcbReference::new("LD0", "LLN0", "events", ReportClass::Unbuffered).unwrap();
    let mut session = CallerUrcbSubscription::new(client, reference, urcb_config(), 50).unwrap();
    for phase in [
        CallerUrcbPhase::ReadEnabled,
        CallerUrcbPhase::ReadReserved,
        CallerUrcbPhase::Reserve,
        CallerUrcbPhase::DataSet,
        CallerUrcbPhase::ReportId,
        CallerUrcbPhase::Options,
        CallerUrcbPhase::Triggers,
        CallerUrcbPhase::BufferTime,
        CallerUrcbPhase::IntegrityPeriod,
        CallerUrcbPhase::Enable,
    ] {
        assert_eq!(session.phase(), phase);
        urcb_step(&mut session, &mut right, false).unwrap();
    }
    assert_eq!(session.phase(), CallerUrcbPhase::Active);
    assert!(session.lease_possible());
    assert_eq!(session.advance::<Infallible>(100).unwrap(), None); // Startup deadline no longer expires Active.
    session.begin_gi(80).unwrap();
    assert_eq!(
        urcb_step(&mut session, &mut right, false).unwrap(),
        CallerUrcbPhase::Active
    );
    session.begin_unsubscribe(100).unwrap();
    assert_eq!(
        urcb_step(&mut session, &mut right, false).unwrap(),
        CallerUrcbPhase::Release
    );
    assert_eq!(
        urcb_step(&mut session, &mut right, false).unwrap(),
        CallerUrcbPhase::Complete
    );
    assert!(!session.lease_possible());
    let (client, phase, lease) = session.into_client();
    assert_eq!(phase, CallerUrcbPhase::Complete);
    assert!(!lease);
    assert_eq!(client.mms().pending_count(), 0);
    assert_eq!(client.mms().invoke_sequence().unwrap().next_id(), Some(20));
}
#[test]
fn caller_urcb_timeout_after_reservation_admission_retains_remote_uncertainty_and_ids() {
    use openiec61850_mms::caller_ied::{rcb::*, report::ReportClass};
    use openiec61850_mms::runner::CallerMmsPollError;
    use openiec61850_osi::TpktStreamError;
    use openiec61850_platform::OperationStop;
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut operations = [MmsOperationSlot::EMPTY; 1];
    let typed = BorrowedMmsClient::new_with_invoke_sequence(
        left,
        &mut operations,
        CallerMmsInvokeSequence::new(7),
    )
    .unwrap();
    let mut item = [0xa5; 64];
    let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
    let reference =
        CallerRcbReference::new("LD0", "LLN0", "events", ReportClass::Unbuffered).unwrap();
    let mut session = CallerUrcbSubscription::new(client, reference, urcb_config(), 50).unwrap();
    urcb_step(&mut session, &mut right, false).unwrap();
    urcb_step(&mut session, &mut right, false).unwrap();
    assert_eq!(session.advance::<Infallible>(1).unwrap(), Some(9));
    assert!(session.lease_possible());
    let mut capture = SubscriptionTransmit(Wire {
        chunk: 1,
        ..Default::default()
    });
    for context in [context().with_deadline(0), context()] {
        assert!(matches!(
            session.poll_next(&mut capture, context),
            Err(CallerMmsPollError::Stream(TpktStreamError::Stopped(
                OperationStop::DeadlineElapsed
            )))
        ));
        assert_eq!(session.pending(), Some(9));
        assert_eq!(capture.0.bytes, [] as [u8; 0]);
    }
    assert_eq!(
        session.advance::<Infallible>(1),
        Err(CallerUrcbError::Deadline)
    );
    assert_eq!(session.phase(), CallerUrcbPhase::Failed);
    assert_eq!(session.pending(), None);
    let (client, _, lease) = session.into_client();
    assert!(lease);
    assert_eq!(client.mms().pending_count(), 0);
    assert_eq!(client.mms().invoke_sequence().unwrap().next_id(), Some(10));
}

#[test]
fn caller_urcb_server_rejections_stop_each_step_and_preserve_possible_reservation() {
    use openiec61850_mms::caller_ied::{rcb::*, report::ReportClass};
    let startup = [
        CallerUrcbPhase::ReadEnabled,
        CallerUrcbPhase::ReadReserved,
        CallerUrcbPhase::Reserve,
        CallerUrcbPhase::DataSet,
        CallerUrcbPhase::ReportId,
        CallerUrcbPhase::Options,
        CallerUrcbPhase::Triggers,
        CallerUrcbPhase::BufferTime,
        CallerUrcbPhase::IntegrityPeriod,
        CallerUrcbPhase::Enable,
    ];
    for rejected in 0..startup.len() {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut operations = [MmsOperationSlot::EMPTY; 1];
        let typed = BorrowedMmsClient::new_with_invoke_sequence(
            left,
            &mut operations,
            CallerMmsInvokeSequence::new(7),
        )
        .unwrap();
        let mut item = [0xa5; 64];
        let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
        let reference =
            CallerRcbReference::new("LD0", "LLN0", "events", ReportClass::Unbuffered).unwrap();
        let mut session =
            CallerUrcbSubscription::new(client, reference, urcb_config(), 50).unwrap();
        for phase in &startup[..rejected] {
            assert_eq!(session.phase(), *phase);
            urcb_step(&mut session, &mut right, false).unwrap();
        }
        let expected = if rejected < 2 {
            CallerUrcbError::AlreadyActive
        } else {
            CallerUrcbError::Denied(3)
        };
        assert_eq!(urcb_step(&mut session, &mut right, true), Err(expected));
        assert_eq!(session.phase(), CallerUrcbPhase::Failed);
        assert_eq!(session.pending(), None);
        assert_eq!(session.lease_possible(), rejected >= 2);
        assert_eq!(session.advance::<Infallible>(1).unwrap(), None);
        let (client, _, _) = session.into_client();
        assert_eq!(client.mms().pending_count(), 0);
        assert_eq!(
            client.mms().invoke_sequence().unwrap().next_id(),
            Some(8 + u32::try_from(rejected).unwrap())
        );
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep the complete atomic scenario and its ordering checks together"
)]
fn brcb_step(
    session: &mut openiec61850_mms::caller_ied::rcb::CallerBrcbSubscription<'_, '_, '_, '_, '_>,
    server: &mut BorrowedMmsRunner<'_, '_>,
    config: openiec61850_mms::caller_ied::rcb::CallerBrcbConfig<'_>,
    mismatch: bool,
) -> Result<
    openiec61850_mms::caller_ied::rcb::CallerBrcbPhase,
    openiec61850_mms::caller_ied::rcb::CallerBrcbError<Infallible>,
> {
    use openiec61850_mms::caller_ied::rcb::*;
    let phase = session.phase();
    let reading = phase == CallerBrcbPhase::ReadEnabled || session.verifying_configuration();
    let id = session.advance::<Infallible>(1).unwrap().unwrap();
    let options = config.common.options.wire_bytes();
    let triggers = [config.common.triggers.wire_byte()];
    let (suffix, value) = match phase {
        CallerBrcbPhase::ReadEnabled | CallerBrcbPhase::Disable => {
            ("RptEna", BorrowedData::Boolean(false))
        }
        CallerBrcbPhase::Reserve => (
            "ResvTms",
            BorrowedData::Integer(i64::from(config.reservation_seconds.unwrap())),
        ),
        CallerBrcbPhase::DataSet => (
            "DatSet",
            BorrowedData::VisibleString(config.common.data_set.as_bytes()),
        ),
        CallerBrcbPhase::ReportId => (
            "RptID",
            BorrowedData::VisibleString(config.common.report_id.as_bytes()),
        ),
        CallerBrcbPhase::Options => (
            "OptFlds",
            BorrowedData::BitString(openiec61850_mms::BitString {
                unused_bits: 6,
                bytes: &options,
            }),
        ),
        CallerBrcbPhase::Triggers => (
            "TrgOps",
            BorrowedData::BitString(openiec61850_mms::BitString {
                unused_bits: 2,
                bytes: &triggers,
            }),
        ),
        CallerBrcbPhase::BufferTime => (
            "BufTm",
            BorrowedData::Unsigned(u64::from(config.common.buffer_time)),
        ),
        CallerBrcbPhase::IntegrityPeriod => (
            "IntgPd",
            BorrowedData::Unsigned(u64::from(config.common.integrity_period)),
        ),
        CallerBrcbPhase::EntryId => (
            "EntryID",
            match &config.start {
                CallerBrcbStart::Resume(entry) => BorrowedData::OctetString(entry),
                CallerBrcbStart::Fresh { .. } => panic!(),
            },
        ),
        CallerBrcbPhase::PurgeBuffer => ("PurgeBuf", BorrowedData::Boolean(true)),
        CallerBrcbPhase::Enable => ("RptEna", BorrowedData::Boolean(true)),
        CallerBrcbPhase::GeneralInterrogation => ("GI", BorrowedData::Boolean(true)),

        CallerBrcbPhase::Release => ("ResvTms", BorrowedData::Integer(0)),
        _ => panic!(),
    };
    let mut capture = SubscriptionTransmit(Wire {
        chunk: 1,
        ..Default::default()
    });
    loop {
        let turn = session.poll_next(&mut capture, context()).unwrap();
        assert!(turn.event.is_none());
        if turn.io.transmit == TpktTransmitStatus::Idle {
            break;
        }
    }
    let BorrowedMmsEvent::Data(data) = event(server, &mut capture.0) else {
        panic!()
    };
    let mapped = format!("LLN0$BR$events${suffix}");
    let mut reply = [0u8; 256];
    let length = if reading {
        let (invoke, request) = decode_read_request_borrowed(data).unwrap();
        assert_eq!(invoke, id);
        let BorrowedVariableAccess::ListOfVariables(variables) = request.variables else {
            panic!()
        };
        assert_eq!(
            variables.iter().next().unwrap().name,
            ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: mapped.as_bytes()
            }
        );
        encode_read_response_into(
            id,
            BorrowedAccessResults::from_slice(&[BorrowedAccessResult::Success(if mismatch {
                BorrowedData::VisibleString(b"different")
            } else {
                value
            })]),
            &mut reply,
        )
        .unwrap()
    } else {
        let (invoke, request) = decode_write_request_borrowed(data).unwrap();
        assert_eq!(invoke, id);
        let BorrowedVariableAccess::ListOfVariables(variables) = request.variables else {
            panic!()
        };
        assert_eq!(
            variables.iter().next().unwrap().name,
            ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: mapped.as_bytes()
            }
        );
        assert_eq!(request.values.iter().len(), 1);
        assert_eq!(request.values.iter().next(), Some(value));
        encode_write_response_into(id, &[WriteResult::Success], &mut reply).unwrap()
    };
    server.queue_data::<Infallible>(&reply[..length]).unwrap();
    let mut wire = drain(server, 1);
    loop {
        if let Some(event) = session.poll_next(&mut wire, context()).unwrap().event {
            assert!(matches!(event, BorrowedMmsEvent::Data(_)));
            break;
        }
    }
    session.accept_response::<Infallible>(1, MmsResponseLimits::default())
}
#[test]
fn caller_brcb_fresh_resume_reservation_purge_and_release_use_explicit_original_client_policy() {
    use openiec61850_mms::caller_ied::{rcb::*, report::ReportClass};
    for start in [
        CallerBrcbStart::Fresh { purge: false },
        CallerBrcbStart::Fresh { purge: true },
        CallerBrcbStart::Resume([0x7a; 8]),
    ] {
        for reservation_seconds in [None, Some(60), Some(-1)] {
            let (mut ls, mut rs, mut lu, mut ru) =
                (Storage::new(), Storage::new(), Upper::new(), Upper::new());
            let (mut left, mut right) = (
                client(&mut ls, &mut lu, true),
                server(&mut rs, &mut ru, true),
            );
            connect(&mut left, &mut right, true);
            let mut operations = [MmsOperationSlot::EMPTY; 1];
            let typed = BorrowedMmsClient::new_with_invoke_sequence(
                left,
                &mut operations,
                CallerMmsInvokeSequence::new(7),
            )
            .unwrap();
            let mut item = [0xa5; 64];
            let client =
                CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
            let reference =
                CallerRcbReference::new("LD0", "LLN0", "events", ReportClass::Buffered).unwrap();
            let config = CallerBrcbConfig {
                common: urcb_config(),
                reservation_seconds,
                start,
            };
            let mut session =
                CallerBrcbSubscription::new_buffered(client, reference, config, 50).unwrap();
            let mut steps = 0;
            let mut verified = 0;
            let mut purged = false;
            let mut resumed = false;
            while session.phase() != CallerBrcbPhase::Active {
                assert!(steps < 12);
                if session.verifying_configuration() {
                    assert!(!session.mutation_possible());
                    verified += 1;
                }
                purged |= session.phase() == CallerBrcbPhase::PurgeBuffer;
                resumed |= session.phase() == CallerBrcbPhase::EntryId;
                brcb_step(&mut session, &mut right, config, false).unwrap();
                steps += 1;
            }
            assert_eq!(
                verified,
                if matches!(start, CallerBrcbStart::Resume(_)) {
                    6
                } else {
                    0
                }
            );
            assert_eq!(
                purged,
                matches!(start, CallerBrcbStart::Fresh { purge: true })
            );
            assert_eq!(resumed, matches!(start, CallerBrcbStart::Resume(_)));
            assert_eq!(session.lease_possible(), reservation_seconds.is_some());
            assert!(session.mutation_possible());
            session.begin_gi(80).unwrap();
            brcb_step(&mut session, &mut right, config, false).unwrap();
            steps += 1;
            session.begin_unsubscribe(100).unwrap();
            brcb_step(&mut session, &mut right, config, false).unwrap();
            steps += 1;
            if reservation_seconds.is_some() {
                assert_eq!(session.phase(), CallerBrcbPhase::Release);
                brcb_step(&mut session, &mut right, config, false).unwrap();
                steps += 1;
            }
            assert_eq!(session.phase(), CallerBrcbPhase::Complete);
            assert!(!session.lease_possible());
            let (client, _, _) = session.into_client();
            assert_eq!(client.mms().pending_count(), 0);
            assert_eq!(
                client.mms().invoke_sequence().unwrap().next_id(),
                Some(7 + steps)
            );
        }
    }
}
#[test]
fn caller_brcb_resume_mismatch_at_each_configuration_field_precedes_all_mutations() {
    use openiec61850_mms::caller_ied::{rcb::*, report::ReportClass};
    for rejected in 0..6 {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut operations = [MmsOperationSlot::EMPTY; 1];
        let typed = BorrowedMmsClient::new_with_invoke_sequence(
            left,
            &mut operations,
            CallerMmsInvokeSequence::new(7),
        )
        .unwrap();
        let mut item = [0xa5; 64];
        let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
        let reference =
            CallerRcbReference::new("LD0", "LLN0", "events", ReportClass::Buffered).unwrap();
        let config = CallerBrcbConfig {
            common: urcb_config(),
            reservation_seconds: Some(60),
            start: CallerBrcbStart::Resume([0x7a; 8]),
        };
        let mut session =
            CallerBrcbSubscription::new_buffered(client, reference, config, 50).unwrap();
        brcb_step(&mut session, &mut right, config, false).unwrap();
        for _ in 0..rejected {
            brcb_step(&mut session, &mut right, config, false).unwrap();
        }
        assert_eq!(
            brcb_step(&mut session, &mut right, config, true),
            Err(CallerBrcbError::ConfigurationMismatch)
        );
        assert_eq!(session.phase(), CallerBrcbPhase::Failed);
        assert!(!session.mutation_possible());
        assert!(!session.lease_possible());
        let (client, _, _) = session.into_client();
        assert_eq!(client.mms().pending_count(), 0);
        assert_eq!(
            client.mms().invoke_sequence().unwrap().next_id(),
            Some(9 + rejected)
        );
    }
}

fn download_step(
    session: &mut openiec61850_mms::caller_ied::files::CallerDownload<'_, '_, '_, '_, '_, '_>,
    server: &mut BorrowedMmsRunner<'_, '_>,
    expected: openiec61850_mms::file_service::BorrowedFileRequest<'_>,
    response: openiec61850_mms::file_service::BorrowedFileResponse<'_>,
) -> Result<
    openiec61850_mms::caller_ied::files::CallerDownloadPhase,
    openiec61850_mms::caller_ied::files::CallerDownloadError<Infallible>,
> {
    use openiec61850_mms::file_service::*;
    let id = session.advance::<Infallible>(1).unwrap().unwrap();
    let mut capture = SubscriptionTransmit(Wire {
        chunk: 1,
        ..Default::default()
    });
    loop {
        let turn = session.poll_next(&mut capture, context()).unwrap();
        assert!(turn.event.is_none());
        if turn.io.transmit == TpktTransmitStatus::Idle {
            break;
        }
    }
    let BorrowedMmsEvent::Data(data) = event(server, &mut capture.0) else {
        panic!()
    };
    assert_eq!(
        decode_file_request_borrowed(data, FileLimits::default()).unwrap(),
        (id, expected)
    );
    let mut reply = [0u8; 256];
    let length =
        encode_file_response_into(id, response, FileLimits::default(), &mut reply).unwrap();
    server.queue_data::<Infallible>(&reply[..length]).unwrap();
    let mut wire = drain(server, 1);
    loop {
        if let Some(event) = session.poll_next(&mut wire, context()).unwrap().event {
            assert!(matches!(event, BorrowedMmsEvent::Data(_)));
            break;
        }
    }
    session.accept_response::<Infallible>(1, MmsResponseLimits::default())
}
#[test]
fn caller_download_publishes_exact_bytes_only_after_close_including_empty_files() {
    use openiec61850_mms::{caller_ied::files::*, file_service::*};
    for bytes in [&b""[..], &b"abcde"[..]] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut operations = [MmsOperationSlot::EMPTY; 1];
        let typed = BorrowedMmsClient::new_with_invoke_sequence(
            left,
            &mut operations,
            CallerMmsInvokeSequence::new(7),
        )
        .unwrap();
        let mut item = [];
        let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
        let components = [&b"config.cid"[..]];
        let name = BorrowedFileName::from_slice(&components);
        let mut buffer = [0xa5; 16];
        let limits = CallerDownloadLimits {
            max_bytes: 16,
            max_chunks: 3,
            wire: FileLimits::default(),
        };
        let mut session = CallerDownload::new(client, name, &mut buffer, limits, 50).unwrap();
        assert!(session.complete().is_none());
        download_step(
            &mut session,
            &mut right,
            BorrowedFileRequest::Open { name, position: 0 },
            BorrowedFileResponse::Open(FileOpenResponse {
                frsm_id: 19,
                attributes: FileAttributes {
                    size: u32::try_from(bytes.len()).unwrap(),
                    last_modified: None,
                },
            }),
        )
        .unwrap();
        let split = bytes.len() / 2;
        let mut requests = 1;
        if split != 0 {
            download_step(
                &mut session,
                &mut right,
                BorrowedFileRequest::Read(19),
                BorrowedFileResponse::Read(FileReadResponse {
                    data: &bytes[..split],
                    more_follows: true,
                }),
            )
            .unwrap();
            requests += 1;
            assert!(session.complete().is_none());
        }
        download_step(
            &mut session,
            &mut right,
            BorrowedFileRequest::Read(19),
            BorrowedFileResponse::Read(FileReadResponse {
                data: &bytes[split..],
                more_follows: false,
            }),
        )
        .unwrap();
        requests += 1;
        assert_eq!(session.phase(), CallerDownloadPhase::Close);
        assert!(session.complete().is_none());
        download_step(
            &mut session,
            &mut right,
            BorrowedFileRequest::Close(19),
            BorrowedFileResponse::Closed,
        )
        .unwrap();
        requests += 1;
        assert_eq!(session.complete(), Some(bytes));
        let (client, buffer, recovery) = session.into_parts();
        assert_eq!(recovery.completed_length, Some(bytes.len()));
        assert_eq!(recovery.handle, None);
        assert!(!recovery.open_uncertain);
        assert_eq!(&buffer[..bytes.len()], bytes);
        assert!(buffer[bytes.len()..].iter().all(|b| *b == 0xa5));
        assert_eq!(client.mms().pending_count(), 0);
        assert_eq!(
            client.mms().invoke_sequence().unwrap().next_id(),
            Some(7 + requests)
        );
    }
}
#[test]
fn caller_download_bad_chunks_hide_staging_and_explicit_cleanup_never_publishes() {
    use openiec61850_mms::{caller_ied::files::*, file_service::*};
    for (read, expected) in [
        (
            FileReadResponse {
                data: b"",
                more_follows: true,
            },
            CallerDownloadError::Stalled,
        ),
        (
            FileReadResponse {
                data: b"x",
                more_follows: false,
            },
            CallerDownloadError::SizeMismatch,
        ),
        (
            FileReadResponse {
                data: b"abcde",
                more_follows: false,
            },
            CallerDownloadError::Limit,
        ),
    ] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut operations = [MmsOperationSlot::EMPTY; 1];
        let typed = BorrowedMmsClient::new_with_invoke_sequence(
            left,
            &mut operations,
            CallerMmsInvokeSequence::new(7),
        )
        .unwrap();
        let mut item = [];
        let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
        let components = [&b"config.cid"[..]];
        let name = BorrowedFileName::from_slice(&components);
        let mut buffer = [0xa5; 16];
        let limits = CallerDownloadLimits {
            max_bytes: 16,
            max_chunks: 3,
            wire: FileLimits::default(),
        };
        let mut session = CallerDownload::new(client, name, &mut buffer, limits, 50).unwrap();
        download_step(
            &mut session,
            &mut right,
            BorrowedFileRequest::Open { name, position: 0 },
            BorrowedFileResponse::Open(FileOpenResponse {
                frsm_id: 19,
                attributes: FileAttributes {
                    size: 4,
                    last_modified: None,
                },
            }),
        )
        .unwrap();
        assert_eq!(
            download_step(
                &mut session,
                &mut right,
                BorrowedFileRequest::Read(19),
                BorrowedFileResponse::Read(read)
            ),
            Err(expected)
        );
        assert_eq!(session.phase(), CallerDownloadPhase::Failed);
        assert!(session.complete().is_none());
        assert_eq!(session.progress(), (0, Some(4)));
        assert_eq!(session.recovery().handle, Some(19));
        assert_eq!(session.advance::<Infallible>(1).unwrap(), None);
        session.begin_cleanup(100).unwrap();
        assert_eq!(
            download_step(
                &mut session,
                &mut right,
                BorrowedFileRequest::Close(19),
                BorrowedFileResponse::Closed
            )
            .unwrap(),
            CallerDownloadPhase::Aborted
        );
        assert!(session.complete().is_none());
        let (_, buffer, recovery) = session.into_parts();
        assert_eq!(recovery.completed_length, None);
        assert_eq!(recovery.handle, None);
        assert_eq!(buffer, [0xa5; 16]);
    }
}
#[test]
fn caller_download_cancelled_open_preserves_unknown_handle_uncertainty_without_retry() {
    use openiec61850_mms::runner::CallerMmsPollError;
    use openiec61850_mms::{caller_ied::files::*, file_service::*};
    use openiec61850_osi::TpktStreamError;
    use openiec61850_platform::OperationStop;
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut operations = [MmsOperationSlot::EMPTY; 1];
    let typed = BorrowedMmsClient::new_with_invoke_sequence(
        left,
        &mut operations,
        CallerMmsInvokeSequence::new(7),
    )
    .unwrap();
    let mut item = [];
    let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
    let components = [&b"config.cid"[..]];
    let name = BorrowedFileName::from_slice(&components);
    let mut buffer = [0xa5; 16];
    let limits = CallerDownloadLimits {
        max_bytes: 16,
        max_chunks: 3,
        wire: FileLimits::default(),
    };
    let mut session = CallerDownload::new(client, name, &mut buffer, limits, 50).unwrap();
    assert_eq!(session.advance::<Infallible>(1).unwrap(), Some(7));
    let mut capture = SubscriptionTransmit(Wire {
        chunk: 1,
        ..Default::default()
    });
    for context in [context().with_deadline(0), context()] {
        assert!(matches!(
            session.poll_next(&mut capture, context),
            Err(CallerMmsPollError::Stream(TpktStreamError::Stopped(
                OperationStop::DeadlineElapsed
            )))
        ));
        assert_eq!(capture.0.bytes, [] as [u8; 0]);
        assert_eq!(session.recovery().pending, Some(7));
    }
    assert_eq!(
        session.advance::<Infallible>(1),
        Err(CallerDownloadError::Deadline)
    );
    assert!(session.recovery().open_uncertain);
    assert_eq!(session.recovery().pending, None);
    assert_eq!(session.begin_cleanup(100), Err(CallerDownloadError::State));
    let (client, buffer, recovery) = session.into_parts();
    assert!(recovery.open_uncertain);
    assert_eq!(recovery.handle, None);
    assert_eq!(buffer, [0xa5; 16]);
    assert_eq!(client.mms().pending_count(), 0);
    assert_eq!(client.mms().invoke_sequence().unwrap().next_id(), Some(8));
}

fn directory_step(
    scan: &mut openiec61850_mms::caller_ied::files::CallerDirectoryScan<'_, '_, '_, '_, '_, '_, '_>,
    server: &mut BorrowedMmsRunner<'_, '_>,
    after: Option<openiec61850_mms::file_service::BorrowedFileName<'_>>,
    entries: &[openiec61850_mms::file_service::BorrowedDirectoryEntry<'_>],
    more_follows: bool,
) -> Result<
    openiec61850_mms::caller_ied::files::CallerDirectoryPhase,
    openiec61850_mms::caller_ied::files::CallerDirectoryError<Infallible>,
> {
    use openiec61850_mms::file_service::*;
    let id = scan.advance::<Infallible>(1).unwrap().unwrap();
    let mut capture = SubscriptionTransmit(Wire {
        chunk: 1,
        ..Default::default()
    });
    loop {
        let turn = scan.poll_next(&mut capture, context()).unwrap();
        assert!(turn.event.is_none());
        if turn.io.transmit == TpktTransmitStatus::Idle {
            break;
        }
    }
    let BorrowedMmsEvent::Data(data) = event(server, &mut capture.0) else {
        panic!()
    };
    assert_eq!(
        decode_file_request_borrowed(data, FileLimits::default()).unwrap(),
        (
            id,
            BorrowedFileRequest::Directory {
                specification: None,
                after
            }
        )
    );
    let mut reply = [0u8; 512];
    let length = encode_file_response_into(
        id,
        BorrowedFileResponse::Directory(BorrowedFileDirectoryResponse {
            entries: BorrowedDirectoryEntries::from_slice(entries),
            more_follows,
        }),
        FileLimits::default(),
        &mut reply,
    )
    .unwrap();
    server.queue_data::<Infallible>(&reply[..length]).unwrap();
    let mut wire = drain(server, 1);
    loop {
        if let Some(event) = scan.poll_next(&mut wire, context()).unwrap().event {
            assert!(matches!(event, BorrowedMmsEvent::Data(_)));
            break;
        }
    }
    scan.accept_response::<Infallible>(1, MmsResponseLimits::default())
}
#[test]
fn caller_directory_retains_complete_pages_and_detaches_snapshot_from_client_lifetime() {
    use openiec61850_mms::{caller_ied::files::*, file_service::*};
    for empty in [false, true] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut operations = [MmsOperationSlot::EMPTY; 1];
        let typed = BorrowedMmsClient::new_with_invoke_sequence(
            left,
            &mut operations,
            CallerMmsInvokeSequence::new(7),
        )
        .unwrap();
        let mut item = [];
        let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
        let mut first = [0xa5; 512];
        let mut second = [0xb6; 512];
        let mut slots = [
            CallerDirectorySlot::new(&mut first),
            CallerDirectorySlot::new(&mut second),
        ];
        let limits = CallerDirectoryLimits {
            max_pages: 2,
            max_entries: 4,
            max_name_bytes: 128,
            max_pdu_bytes: 1024,
            max_comparisons: 16,
            max_comparison_bytes: 1024,
            wire: FileLimits::default(),
        };
        let mut scan = CallerDirectoryScan::new(client, None, &mut slots, limits, 50).unwrap();
        let a = [&b"cfg/"[..], &b"a.cid"[..]];
        let b = [&b"cfg/"[..], &b"b.cid"[..]];
        let entry_a = BorrowedDirectoryEntry {
            name: BorrowedFileName::from_slice(&a),
            attributes: FileAttributes {
                size: 12,
                last_modified: None,
            },
        };
        let entry_b = BorrowedDirectoryEntry {
            name: BorrowedFileName::from_slice(&b),
            attributes: FileAttributes {
                size: 13,
                last_modified: Some(b"20261010120000Z"),
            },
        };
        if empty {
            directory_step(&mut scan, &mut right, None, &[], false).unwrap();
        } else {
            directory_step(&mut scan, &mut right, None, &[entry_a], true).unwrap();
            assert!(scan.complete().is_none());
            assert_eq!(scan.progress().0, 1);
            directory_step(&mut scan, &mut right, Some(entry_a.name), &[entry_b], false).unwrap();
        }
        assert_eq!(scan.phase(), CallerDirectoryPhase::Complete);
        let Ok((client, snapshot)) = scan.into_snapshot() else {
            panic!()
        };
        assert_eq!(client.mms().pending_count(), 0);
        assert_eq!(
            client.mms().invoke_sequence().unwrap().next_id(),
            Some(if empty { 8 } else { 9 })
        );
        let _ = client;
        assert_eq!(snapshot.pages(), if empty { 1 } else { 2 });
        assert_eq!(snapshot.len(), if empty { 0 } else { 2 });
        assert_eq!(snapshot.is_empty(), empty);
        if empty {
            assert_eq!(snapshot.entries().count(), 0);
        } else {
            let entries: Vec<_> = snapshot.entries().collect();
            assert_eq!(entries, [entry_a, entry_b]);
            assert!(snapshot.page(0).unwrap().more_follows);
            assert!(!snapshot.page(1).unwrap().more_follows);
        }
        assert!(snapshot.page(snapshot.pages()).is_none());
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One fixture checks the full directory publication contract"
)]
fn caller_directory_rejects_cycling_names_stalled_pages_and_late_budget_without_publication() {
    use openiec61850_mms::{caller_ied::files::*, file_service::*};
    for case in 0..6 {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut operations = [MmsOperationSlot::EMPTY; 1];
        let typed = BorrowedMmsClient::new_with_invoke_sequence(
            left,
            &mut operations,
            CallerMmsInvokeSequence::new(7),
        )
        .unwrap();
        let mut item = [];
        let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
        let mut first = [0xa5; 512];
        let mut second = [0xb6; 512];
        let mut slots = [
            CallerDirectorySlot::new(&mut first),
            CallerDirectorySlot::new(&mut second[..if case == 4 { 4 } else { 512 }]),
        ];
        let limits = CallerDirectoryLimits {
            max_pages: 2,
            max_entries: 4,
            max_name_bytes: if case == 3 { 2 } else { 128 },
            max_pdu_bytes: 1024,
            max_comparisons: 16,
            max_comparison_bytes: 1024,
            wire: FileLimits::default(),
        };
        let mut scan = CallerDirectoryScan::new(client, None, &mut slots, limits, 50).unwrap();
        if case == 5 {
            use openiec61850_mms::runner::CallerMmsPollError;
            use openiec61850_osi::TpktStreamError;
            use openiec61850_platform::OperationStop;

            scan.advance::<Infallible>(0).unwrap();
            let pending = scan.pending();
            assert_eq!(pending, Some(7));
            let mut capture = SubscriptionTransmit(Wire {
                chunk: 1,
                ..Default::default()
            });
            for context in [context().with_deadline(0), context()] {
                assert!(matches!(
                    scan.poll_next(&mut capture, context),
                    Err(CallerMmsPollError::Stream(TpktStreamError::Stopped(
                        OperationStop::DeadlineElapsed
                    )))
                ));
                assert_eq!(capture.0.bytes, [] as [u8; 0]);
                assert_eq!(scan.pending(), pending);
            }
            scan.cancel::<Infallible>().unwrap();
            assert_eq!(scan.pending(), None);
            continue;
        }
        let a = [&b"ab"[..]];
        let split = [&b"a"[..], &b"b"[..]];
        let b = [&b"cd"[..]];
        let attrs = FileAttributes {
            size: 1,
            last_modified: None,
        };
        let entry_a = BorrowedDirectoryEntry {
            name: BorrowedFileName::from_slice(&a),
            attributes: attrs,
        };
        let entry_split = BorrowedDirectoryEntry {
            name: BorrowedFileName::from_slice(&split),
            attributes: attrs,
        };
        let entry_b = BorrowedDirectoryEntry {
            name: BorrowedFileName::from_slice(&b),
            attributes: attrs,
        };
        directory_step(&mut scan, &mut right, None, &[entry_a], true).unwrap();
        let progress = scan.progress();
        let result = match case {
            0 => directory_step(&mut scan, &mut right, Some(entry_a.name), &[entry_a], false),
            1 => directory_step(
                &mut scan,
                &mut right,
                Some(entry_a.name),
                &[entry_split],
                false,
            ),
            2 => directory_step(&mut scan, &mut right, Some(entry_a.name), &[], true),
            _ => directory_step(&mut scan, &mut right, Some(entry_a.name), &[entry_b], false),
        };
        let expected = match case {
            0 | 1 => CallerDirectoryError::Duplicate,
            2 => CallerDirectoryError::Stalled,
            _ => CallerDirectoryError::Limit,
        };
        assert_eq!(result, Err(expected));
        assert_eq!(scan.phase(), CallerDirectoryPhase::Failed);
        assert!(scan.complete().is_none());
        assert_eq!(scan.progress(), progress);
        assert_eq!(scan.pending(), None);
        let (client, slots, phase, pending) = scan.into_parts();
        assert_eq!(phase, CallerDirectoryPhase::Failed);
        assert_eq!(pending, None);
        assert_eq!(client.mms().pending_count(), 0);
        let _ = client;
        let _ = slots;
        assert_eq!(second, [0xb6; 512]); // Entire rejected destination region is untouched.
    }
}

fn upload_incoming(
    upload: &mut openiec61850_mms::caller_ied::files::CallerUpload<'_, '_, '_, '_, '_, '_>,
    server: &mut BorrowedMmsRunner<'_, '_>,
    request: openiec61850_mms::file_service::BorrowedFileRequest<'_>,
) {
    use openiec61850_mms::file_service::*;
    let mut output = [0u8; 256];
    // Incoming ID deliberately equals the independent outgoing ObtainFile ID.
    let length = encode_file_request_into(7, request, FileLimits::default(), &mut output).unwrap();
    server.queue_data::<Infallible>(&output[..length]).unwrap();
    let mut wire = drain(server, 1);
    loop {
        if let Some(event) = upload.poll_next(&mut wire, context()).unwrap().event {
            assert!(matches!(event, BorrowedMmsEvent::Data(_)));
            break;
        }
    }
}
fn upload_outgoing(
    upload: &mut openiec61850_mms::caller_ied::files::CallerUpload<'_, '_, '_, '_, '_, '_>,
    server: &mut BorrowedMmsRunner<'_, '_>,
    expected: openiec61850_mms::file_service::BorrowedFileResponse<'_>,
) {
    use openiec61850_mms::file_service::*;
    let mut capture = SubscriptionTransmit(Wire {
        chunk: 1,
        ..Default::default()
    });
    loop {
        let turn = upload.poll_next(&mut capture, context()).unwrap();
        assert!(turn.event.is_none());
        if turn.io.transmit == TpktTransmitStatus::Idle {
            break;
        }
    }
    let BorrowedMmsEvent::Data(data) = event(server, &mut capture.0) else {
        panic!()
    };
    assert_eq!(
        decode_file_response_borrowed(data, FileLimits::default()).unwrap(),
        (7, expected)
    );
    assert_eq!(
        upload.client().mms().pending_operation(7),
        Some(MmsOperation::File(FileOperation::Obtain))
    );
}
fn upload_begin_wire(
    upload: &mut openiec61850_mms::caller_ied::files::CallerUpload<'_, '_, '_, '_, '_, '_>,
    server: &mut BorrowedMmsRunner<'_, '_>,
    source: openiec61850_mms::file_service::BorrowedFileName<'_>,
    destination: openiec61850_mms::file_service::BorrowedFileName<'_>,
) {
    use openiec61850_mms::file_service::*;
    assert_eq!(upload.begin::<Infallible>(1).unwrap(), 7);
    let mut capture = SubscriptionTransmit(Wire {
        chunk: 1,
        ..Default::default()
    });
    loop {
        let turn = upload.poll_next(&mut capture, context()).unwrap();
        assert!(turn.event.is_none());
        if turn.io.transmit == TpktTransmitStatus::Idle {
            break;
        }
    }
    let BorrowedMmsEvent::Data(data) = event(server, &mut capture.0) else {
        panic!()
    };
    assert_eq!(
        decode_file_request_borrowed(data, FileLimits::default()).unwrap(),
        (
            7,
            BorrowedFileRequest::Obtain {
                source,
                destination
            }
        )
    );
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep the complete atomic scenario and its ordering checks together"
)]
fn caller_upload_serves_exact_source_once_per_packet_with_explicit_chunk_budget_and_final_ack() {
    use openiec61850_mms::{caller_ied::files::*, file_service::*};
    for (bytes, ending) in [
        (&b""[..], 0),
        (&b"abcde"[..], 0),
        (&b""[..], 1),
        (&b"abcde"[..], 1),
        (&b""[..], 2),
        (&b"abcde"[..], 2),
        (&b"abcde"[..], 3),
        (&b"abcde"[..], 4),
    ] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut operations = [MmsOperationSlot::EMPTY; 1];
        let typed = BorrowedMmsClient::new_with_invoke_sequence(
            left,
            &mut operations,
            CallerMmsInvokeSequence::new(7),
        )
        .unwrap();
        let mut item = [];
        let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
        let a = [&b"source.cid"[..]];
        let b = [&b"destination.cid"[..]];
        let source = BorrowedFileName::from_slice(&a);
        let destination = BorrowedFileName::from_slice(&b);
        let limits = CallerUploadLimits {
            max_bytes: 32,
            max_chunks: 3,
            max_chunk_bytes: 2,
            wire: FileLimits::default(),
        };
        let mut upload =
            CallerUpload::new(client, source, destination, bytes, 19, limits, 50).unwrap();
        if ending == 3 {
            use openiec61850_mms::runner::CallerMmsPollError;
            use openiec61850_osi::TpktStreamError;
            use openiec61850_platform::OperationStop;
            assert_eq!(upload.begin::<Infallible>(0).unwrap(), 7);
            let mut capture = SubscriptionTransmit(Wire {
                chunk: 1,
                ..Default::default()
            });
            for context in [context().with_deadline(0), context()] {
                assert!(matches!(
                    upload.poll_next(&mut capture, context),
                    Err(CallerMmsPollError::Stream(TpktStreamError::Stopped(
                        OperationStop::DeadlineElapsed
                    )))
                ));
                assert_eq!(capture.0.bytes, [] as [u8; 0]);
                assert_eq!(upload.recovery().pending, Some(7));
                assert_eq!(upload.recovery().deadline_ms, 50);
            }
            upload.cancel::<Infallible>().unwrap();
            assert!(upload.recovery().pending.is_none());
            continue;
        }
        upload_begin_wire(&mut upload, &mut right, source, destination);
        upload_incoming(
            &mut upload,
            &mut right,
            BorrowedFileRequest::Open {
                name: source,
                position: 0,
            },
        );
        assert_eq!(
            upload.serve_source::<Infallible>(1, 0),
            Err(CallerUploadError::State)
        );
        assert_eq!(
            upload.serve_source::<Infallible>(1, 2).unwrap(),
            CallerUploadPhase::Reading
        );
        assert_eq!(
            upload.serve_source::<Infallible>(1, 2),
            Err(CallerUploadError::State)
        );
        upload_outgoing(
            &mut upload,
            &mut right,
            BorrowedFileResponse::Open(FileOpenResponse {
                frsm_id: 19,
                attributes: FileAttributes {
                    size: u32::try_from(bytes.len()).unwrap(),
                    last_modified: None,
                },
            }),
        );
        let mut offset = 0;
        loop {
            upload_incoming(&mut upload, &mut right, BorrowedFileRequest::Read(19));
            let end = offset + (bytes.len() - offset).min(2);
            upload.serve_source::<Infallible>(1, 2).unwrap();
            assert_eq!(upload.progress(), (end, bytes.len()));
            assert_eq!(
                upload.serve_source::<Infallible>(1, 2),
                Err(CallerUploadError::State)
            );
            upload_outgoing(
                &mut upload,
                &mut right,
                BorrowedFileResponse::Read(FileReadResponse {
                    data: &bytes[offset..end],
                    more_follows: end < bytes.len(),
                }),
            );
            offset = end;
            if offset == bytes.len() {
                break;
            }
        }
        assert_eq!(upload.phase(), CallerUploadPhase::Eof);
        upload_incoming(&mut upload, &mut right, BorrowedFileRequest::Close(19));
        assert_eq!(
            upload.serve_source::<Infallible>(1, 2).unwrap(),
            CallerUploadPhase::Closed
        );
        upload_outgoing(&mut upload, &mut right, BorrowedFileResponse::Closed);
        let closed = upload.recovery();
        assert_eq!(closed.invoke_id, Some(7));
        assert_eq!(closed.deadline_ms, 50);
        assert_eq!(closed.total_bytes, bytes.len());
        assert!(closed.source_opened && closed.source_close_queued && closed.destination_uncertain);
        assert_eq!(upload.names(), (source, destination));
        if ending == 1 {
            upload.cancel::<Infallible>().unwrap();
            let cancelled = upload.recovery();
            assert_eq!(cancelled.invoke_id, closed.invoke_id);
            assert_eq!(cancelled.pending, None);
            assert_eq!(cancelled.supplied_bytes, bytes.len());
            assert!(
                cancelled.source_opened
                    && cancelled.source_close_queued
                    && cancelled.destination_uncertain
            );
            upload.cancel::<Infallible>().unwrap();
            assert_eq!(upload.recovery(), cancelled);
            assert_eq!(upload.begin::<Infallible>(1), Err(CallerUploadError::State));
            let (client, recovery) = upload.into_client();
            assert_eq!(recovery, cancelled);
            assert_eq!(client.mms().pending_count(), 0);
            continue;
        }
        let mut reply = [0u8; 128];
        let length = if ending == 4 {
            use openiec61850_mms::error_pdu::*;
            encode_confirmed_error_into(
                ConfirmedErrorPdu {
                    invoke_id: 7,
                    modifier_position: None,
                    service_error: ServiceError {
                        error_class: ErrorClass {
                            class: 11,
                            value: 8,
                        },
                        additional_code: None,
                        additional_description: None,
                        service_specific_information: None,
                    },
                },
                ErrorPduLimits::default(),
                &mut reply,
            )
            .unwrap()
        } else {
            encode_file_response_into(
                7,
                BorrowedFileResponse::Obtained,
                FileLimits::default(),
                &mut reply,
            )
            .unwrap()
        };
        right.queue_data::<Infallible>(&reply[..length]).unwrap();
        let mut wire = drain(&mut right, 1);
        loop {
            if let Some(event) = upload.poll_next(&mut wire, context()).unwrap().event {
                assert!(matches!(event, BorrowedMmsEvent::Data(_)));
                break;
            }
        }
        if ending == 2 || ending == 4 {
            let (now, expected) = if ending == 2 {
                (50, CallerUploadError::Deadline)
            } else {
                (1, CallerUploadError::Negative)
            };
            assert_eq!(
                upload.accept_response::<Infallible>(now, MmsResponseLimits::default()),
                Err(expected)
            );
            let failed = upload.recovery();
            assert_eq!(failed.phase, CallerUploadPhase::Failed);
            assert_eq!(failed.invoke_id, Some(7));
            assert_eq!(failed.pending, None);
            assert!(
                failed.source_opened && failed.source_close_queued && failed.destination_uncertain
            );
            assert_eq!(failed.supplied_bytes, bytes.len());
            assert_eq!(upload.begin::<Infallible>(1), Err(CallerUploadError::State));
            assert_eq!(upload.recovery(), failed);
            let (client, recovery) = upload.into_client();
            assert_eq!(recovery, failed);
            assert_eq!(client.mms().pending_count(), 0);
            assert_eq!(client.mms().invoke_sequence().unwrap().next_id(), Some(8));
            if ending == 4 {
                use openiec61850_mms::confirmed::{
                    IdentifyResponse, decode_identify_request, encode_identify_response_into,
                };
                let mut client = client;
                assert_eq!(client.identify::<Infallible>(50).unwrap(), 8);
                let mut outbound = drain_acse(client.mms_mut().acse_mut(), 1);
                let BorrowedMmsEvent::Data(request) = event(&mut right, &mut outbound) else {
                    panic!("expected Identify request");
                };
                assert_eq!(decode_identify_request(request).unwrap(), 8);
                let length = encode_identify_response_into(
                    8,
                    IdentifyResponse {
                        vendor_name: b"vendor",
                        model_name: b"model",
                        revision: b"1",
                    },
                    &mut reply,
                )
                .unwrap();
                right.queue_data::<Infallible>(&reply[..length]).unwrap();
                let mut inbound = drain(&mut right, 1);
                loop {
                    if let Some(event) = client.poll_next(&mut inbound, context()).unwrap().event {
                        assert!(matches!(event, BorrowedMmsEvent::Data(_)));
                        break;
                    }
                }
                let response = client
                    .accept_response::<Infallible>(1, MmsResponseLimits::default())
                    .unwrap();
                assert_eq!(response.invoke_id, 8);
                assert!(matches!(
                    response.value,
                    BorrowedMmsResponseValue::Identify(_)
                ));
                assert_eq!(recovery, failed);
            }
            continue;
        }
        assert_eq!(
            upload
                .accept_response::<Infallible>(1, MmsResponseLimits::default())
                .unwrap(),
            CallerUploadPhase::Complete
        );
        let (client, recovery) = upload.into_client();
        assert_eq!(recovery.supplied_bytes, bytes.len());
        assert_eq!(recovery.pending, None);
        assert_eq!(recovery.invoke_id, Some(7));
        assert!(!recovery.destination_uncertain);
        assert_eq!(client.mms().pending_count(), 0);
        assert_eq!(client.mms().invoke_sequence().unwrap().next_id(), Some(8));
    }
}
#[test]
fn caller_upload_automatically_fits_the_directional_pdu_budget() {
    check_caller_upload_read_budget(false);
    check_caller_upload_read_budget(true);
}

#[allow(
    clippy::too_many_lines,
    reason = "One fixture verifies the complete service lifecycle"
)]
fn check_caller_upload_read_budget(queue_limited: bool) {
    use openiec61850_mms::{caller_ied::files::*, file_service::*};
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let mut left = client_with_framing(
        &mut ls,
        &mut lu,
        true,
        100,
        1024,
        Some(1024),
        TpktStreamLimits {
            maximum_pending_transmit: if queue_limited { 512 } else { 4096 },
            ..framing()
        },
    );
    let peer_limit = if queue_limited { 1024 } else { 128 };
    let mut right = server_with_policy(
        &mut rs,
        &mut ru,
        true,
        512,
        ServerPolicy {
            local_detail_called: Some(peer_limit),
            ..policy()
        },
    );
    connect(&mut left, &mut right, true);
    assert_eq!(
        left.transmit_pdu_limit(),
        usize::try_from(peer_limit).unwrap()
    );
    assert_eq!(right.transmit_pdu_limit(), 1024);
    let capacity = left.file_response_pdu_limit();
    if queue_limited {
        assert!(capacity < 512);
    } else {
        assert_eq!(capacity, 128);
    }
    let mut operations = [MmsOperationSlot::EMPTY; 1];
    let typed = BorrowedMmsClient::new_with_invoke_sequence(
        left,
        &mut operations,
        CallerMmsInvokeSequence::new(7),
    )
    .unwrap();
    let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut []);
    let source_parts = [b"source".as_slice()];
    let destination_parts = [b"destination".as_slice()];
    let source = BorrowedFileName::from_slice(&source_parts);
    let destination = BorrowedFileName::from_slice(&destination_parts);
    let payload = core::array::from_fn::<_, 600, _>(|index| u8::try_from(index % 251).unwrap());
    let bytes = &payload[..if queue_limited { 600 } else { 160 }];
    let mut upload = CallerUpload::new(
        client,
        source,
        destination,
        bytes,
        19,
        CallerUploadLimits {
            max_bytes: bytes.len(),
            max_chunks: 3,
            max_chunk_bytes: bytes.len(),
            wire: FileLimits::default(),
        },
        50,
    )
    .unwrap();
    upload_begin_wire(&mut upload, &mut right, source, destination);
    upload_incoming(
        &mut upload,
        &mut right,
        BorrowedFileRequest::Open {
            name: source,
            position: 0,
        },
    );
    upload.serve_source::<Infallible>(1, 64).unwrap();
    upload_outgoing(
        &mut upload,
        &mut right,
        BorrowedFileResponse::Open(FileOpenResponse {
            frsm_id: 19,
            attributes: FileAttributes {
                size: u32::try_from(bytes.len()).unwrap(),
                last_modified: None,
            },
        }),
    );
    let first = (1..bytes.len())
        .rev()
        .find(|&length| {
            measure_file_response(
                7,
                BorrowedFileResponse::Read(FileReadResponse {
                    data: &bytes[..length],
                    more_follows: true,
                }),
                FileLimits::default(),
            )
            .unwrap()
                <= capacity
        })
        .unwrap();
    assert!(first < bytes.len());
    if !queue_limited {
        assert_eq!(first, 118);
    }
    for (chunk, more_follows) in [(&bytes[..first], true), (&bytes[first..], false)] {
        upload_incoming(&mut upload, &mut right, BorrowedFileRequest::Read(19));
        upload.serve_source::<Infallible>(1, bytes.len()).unwrap();
        upload_outgoing(
            &mut upload,
            &mut right,
            BorrowedFileResponse::Read(FileReadResponse {
                data: chunk,
                more_follows,
            }),
        );
    }
    assert_eq!(upload.progress(), (bytes.len(), bytes.len()));
    upload_incoming(&mut upload, &mut right, BorrowedFileRequest::Close(19));
    assert_eq!(
        upload.serve_source::<Infallible>(1, 64),
        Ok(CallerUploadPhase::Closed)
    );
    upload_outgoing(&mut upload, &mut right, BorrowedFileResponse::Closed);
}

#[test]
fn caller_upload_rejects_invalid_source_requests_and_acknowledges_early_close() {
    use openiec61850_mms::{caller_ied::files::*, file_service::*};
    for case in 0..4 {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut operations = [MmsOperationSlot::EMPTY; 1];
        let typed = BorrowedMmsClient::new_with_invoke_sequence(
            left,
            &mut operations,
            CallerMmsInvokeSequence::new(7),
        )
        .unwrap();
        let mut item = [];
        let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
        let a = [&b"source.cid"[..]];
        let b = [&b"destination.cid"[..]];
        let source = BorrowedFileName::from_slice(&a);
        let destination = BorrowedFileName::from_slice(&b);
        let limits = CallerUploadLimits {
            max_bytes: 32,
            max_chunks: 3,
            max_chunk_bytes: 2,
            wire: FileLimits::default(),
        };
        let mut upload =
            CallerUpload::new(client, source, destination, b"abcde", 19, limits, 50).unwrap();
        upload_begin_wire(&mut upload, &mut right, source, destination);
        if case >= 2 {
            upload_incoming(
                &mut upload,
                &mut right,
                BorrowedFileRequest::Open {
                    name: source,
                    position: 0,
                },
            );
            upload.serve_source::<Infallible>(1, 2).unwrap();
            upload_outgoing(
                &mut upload,
                &mut right,
                BorrowedFileResponse::Open(FileOpenResponse {
                    frsm_id: 19,
                    attributes: FileAttributes {
                        size: 5,
                        last_modified: None,
                    },
                }),
            );
        }
        let request = match case {
            0 => BorrowedFileRequest::Open {
                name: destination,
                position: 0,
            },
            1 => BorrowedFileRequest::Open {
                name: source,
                position: 1,
            },
            2 => BorrowedFileRequest::Read(20),
            _ => BorrowedFileRequest::Close(19),
        };
        upload_incoming(&mut upload, &mut right, request);
        if case == 3 {
            upload.serve_source::<Infallible>(1, 2).unwrap();
            upload_outgoing(&mut upload, &mut right, BorrowedFileResponse::Closed);
            assert_eq!(upload.phase(), CallerUploadPhase::Closed);
            assert!(upload.recovery().source_close_queued);
        } else {
            assert_eq!(
                upload.serve_source::<Infallible>(1, 2),
                Err(CallerUploadError::Unauthorized)
            );
            assert_eq!(upload.phase(), CallerUploadPhase::Failed);
        }
        assert_eq!(upload.progress(), (0, 5));
        assert_eq!(upload.recovery().pending, Some(7));
        assert!(upload.recovery().destination_possible);
        upload.cancel::<Infallible>().unwrap();
        let (client, recovery) = upload.into_client();
        assert_eq!(recovery.pending, None);
        assert!(recovery.destination_possible);
        assert_eq!(client.mms().pending_count(), 0);
        assert_eq!(client.mms().invoke_sequence().unwrap().next_id(), Some(8));
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep the complete atomic scenario and its ordering checks together"
)]
fn caller_control_discovery_and_checked_command_use_original_ids_and_complete_co_cf_mapping() {
    use openiec61850_mms::{caller_ied::control::*, variable_access::type_description::*};
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut operations = [MmsOperationSlot::EMPTY; 3];
    let typed = BorrowedMmsClient::new_with_invoke_sequence(
        left,
        &mut operations,
        CallerMmsInvokeSequence::new(7),
    )
    .unwrap();
    let mut item = [0xa5; 64];
    let mut client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
    let reference = CallerControlReference::new("LD0/CSWI1.Pos").unwrap();
    assert_eq!(
        client
            .read_control_model::<Infallible>(reference, 50)
            .unwrap(),
        7
    );
    let mut wire = drain_acse(client.mms_mut().acse_mut(), 1);
    let BorrowedMmsEvent::Data(data) = event(&mut right, &mut wire) else {
        panic!()
    };
    let (id, request) = decode_read_request_borrowed(data).unwrap();
    assert_eq!(id, 7);
    let BorrowedVariableAccess::ListOfVariables(variables) = request.variables else {
        panic!()
    };
    assert_eq!(
        variables.iter().next().unwrap().name,
        ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"CSWI1$CF$Pos$ctlModel"
        }
    );
    assert_eq!(
        client
            .control_attributes::<Infallible>(
                reference,
                CallerControlAttribute::Operate,
                TypeLimits::default(),
                50
            )
            .unwrap(),
        8
    );
    let mut wire = drain_acse(client.mms_mut().acse_mut(), 1);
    let BorrowedMmsEvent::Data(data) = event(&mut right, &mut wire) else {
        panic!()
    };
    assert_eq!(
        decode_request(data, TypeLimits::default()).unwrap(),
        (
            8,
            ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: b"CSWI1$CO$Pos$Oper"
            }
        )
    );
    let boolean = BorrowedTypeDescription::Boolean;
    let integer = BorrowedTypeDescription::Integer(8);
    let unsigned = BorrowedTypeDescription::Unsigned(8);
    let octets = BorrowedTypeDescription::OctetString(-64);
    let time = BorrowedTypeDescription::UtcTime;
    let origin_components = [
        BorrowedTypeComponent {
            name: Some(b"orCat"),
            description: BorrowedType::from_node(&integer),
        },
        BorrowedTypeComponent {
            name: Some(b"orIdent"),
            description: BorrowedType::from_node(&octets),
        },
    ];
    let origin_schema =
        BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&origin_components));
    let components = [
        BorrowedTypeComponent {
            name: Some(b"ctlVal"),
            description: BorrowedType::from_node(&boolean),
        },
        BorrowedTypeComponent {
            name: Some(b"origin"),
            description: BorrowedType::from_node(&origin_schema),
        },
        BorrowedTypeComponent {
            name: Some(b"ctlNum"),
            description: BorrowedType::from_node(&unsigned),
        },
        BorrowedTypeComponent {
            name: Some(b"T"),
            description: BorrowedType::from_node(&time),
        },
        BorrowedTypeComponent {
            name: Some(b"Test"),
            description: BorrowedType::from_node(&boolean),
        },
    ];
    let schema =
        BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&components));
    let command = CallerControlCommand {
        value: BorrowedData::Boolean(true),
        origin: ControlOrigin {
            category: 3,
            identifier: b"application",
        },
        timestamp: [1; 8],
        operate_at: None,
        test: false,
        checks: ControlChecks::new(false, false),
    };
    let mut output = [0xa5; 512];
    let payload = command
        .payload_into(
            CallerControlAttribute::Operate,
            BorrowedType::from_node(&schema),
            17,
            false,
            TypeLimits::default(),
            DataLimits::default(),
            &mut output,
        )
        .unwrap();
    assert_eq!(
        client
            .write_control::<Infallible>(reference, payload, 50)
            .unwrap(),
        9
    );
    let mut wire = drain_acse(client.mms_mut().acse_mut(), 1);
    let BorrowedMmsEvent::Data(data) = event(&mut right, &mut wire) else {
        panic!()
    };
    let (id, request) = decode_write_request_borrowed(data).unwrap();
    assert_eq!(id, 9);
    let BorrowedVariableAccess::ListOfVariables(variables) = request.variables else {
        panic!()
    };
    assert_eq!(
        variables.iter().next().unwrap().name,
        ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"CSWI1$CO$Pos$Oper"
        }
    );
    assert_eq!(request.values.iter().next(), Some(payload.value()));
    // Enhanced termination may arrive before the original Oper acknowledgement.
    let report_variables = [BorrowedVariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"CSWI1$CO$Pos$Oper",
        },
        alternate_access: None,
    }];
    let report_results = [BorrowedAccessResult::Success(payload.value())];
    let mut report_bytes = [0u8; 512];
    let report_limits = InformationReportLimits::default();
    let report_length = encode_information_report_into(
        BorrowedInformationReport {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
                &report_variables,
            )),
            results: BorrowedAccessResults::from_slice(&report_results),
        },
        report_limits,
        &mut report_bytes,
    )
    .unwrap();
    right
        .queue_data::<Infallible>(&report_bytes[..report_length])
        .unwrap();
    let mut wire = drain(&mut right, 1);
    loop {
        if let Some(event) = client.poll_next(&mut wire, context()).unwrap().event {
            assert!(matches!(event, BorrowedMmsEvent::Data(_)));
            break;
        }
    }
    let binding = CallerTerminationBinding::new(
        report_variables[0].name,
        BorrowedType::from_node(&schema),
        command.origin,
        17,
        TypeLimits::default(),
        DataLimits::default(),
    )
    .unwrap();
    assert_eq!(
        client
            .accept_control_termination::<Infallible>(binding, report_limits)
            .unwrap(),
        Some(CommandTermination::Success)
    );
    assert_eq!(
        client.mms().pending_operation(9),
        Some(MmsOperation::Write { expected_count: 1 })
    );
    assert_eq!(client.mms().pending_count(), 3);
    assert_eq!(client.mms().invoke_sequence().unwrap().next_id(), Some(10));
}

fn control_session_ack(
    session: &mut openiec61850_mms::caller_ied::control::CallerControlSession<
        '_,
        '_,
        '_,
        '_,
        '_,
        '_,
        '_,
    >,
    server: &mut BorrowedMmsRunner<'_, '_>,
    normal_select: bool,
    early: Option<&[u8]>,
    deny: bool,
) -> Result<
    openiec61850_mms::caller_ied::control::CallerControlPhase,
    openiec61850_mms::caller_ied::control::CallerControlSessionError<Infallible>,
> {
    use openiec61850_mms::caller_ied::control::*;
    let id = session.recovery().pending.unwrap();
    let mut capture = SubscriptionTransmit(Wire {
        chunk: 1,
        ..Default::default()
    });
    loop {
        let turn = session.poll_next(&mut capture, context()).unwrap();
        assert!(turn.event.is_none());
        if turn.io.transmit == TpktTransmitStatus::Idle {
            break;
        }
    }
    let BorrowedMmsEvent::Data(data) = event(server, &mut capture.0) else {
        panic!()
    };
    if normal_select {
        let (invoke, _) = decode_read_request_borrowed(data).unwrap();
        assert_eq!(invoke, id);
    } else {
        let (invoke, request) = decode_write_request_borrowed(data).unwrap();
        assert_eq!(invoke, id);
        let BorrowedData::Structure(values) = request.values.iter().next().unwrap() else {
            panic!()
        };
        assert_eq!(values.iter().nth(2), Some(BorrowedData::Unsigned(255)));
    }
    if let Some(report) = early {
        server.queue_data::<Infallible>(report).unwrap();
        let mut wire = drain(server, 1);
        loop {
            if let Some(event) = session.poll_next(&mut wire, context()).unwrap().event {
                assert!(matches!(event, BorrowedMmsEvent::Data(_)));
                break;
            }
        }
        assert_eq!(
            session
                .accept_termination::<Infallible>(1, openiec61850_mms::variable_access::information_report::InformationReportLimits::default())
                .unwrap(),
            Some(CommandTermination::Success)
        );
        assert_eq!(session.phase(), CallerControlPhase::Operating);
        assert_eq!(session.recovery().pending, Some(id));
    }
    let mut response = [0u8; 256];
    let length = if normal_select {
        encode_read_response_into(
            id,
            BorrowedAccessResults::from_slice(&[if deny {
                BorrowedAccessResult::Failure(3)
            } else {
                BorrowedAccessResult::Success(BorrowedData::VisibleString(b"peer-selection-token"))
            }]),
            &mut response,
        )
        .unwrap()
    } else {
        encode_write_response_into(
            id,
            &[if deny {
                WriteResult::Failure(3)
            } else {
                WriteResult::Success
            }],
            &mut response,
        )
        .unwrap()
    };
    server
        .queue_data::<Infallible>(&response[..length])
        .unwrap();
    let mut wire = drain(server, 1);
    loop {
        if let Some(event) = session.poll_next(&mut wire, context()).unwrap().event {
            assert!(matches!(event, BorrowedMmsEvent::Data(_)));
            break;
        }
    }
    session.accept_response::<Infallible>(1, MmsResponseLimits::default())
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep the complete atomic scenario and its ordering checks together"
)]
fn caller_control_sessions_preserve_selected_command_numbers_early_termination_and_scheduled_outcomes()
 {
    use openiec61850_mms::{
        caller_ied::control::*,
        variable_access::{information_report::*, type_description::*},
    };
    for model in [
        ControlModel::DirectNormal,
        ControlModel::SboNormal,
        ControlModel::DirectEnhanced,
        ControlModel::SboEnhanced,
    ] {
        for scheduled in [false, true] {
            for mode in 0..3 {
                if mode == 2
                    && !matches!(model, ControlModel::SboNormal | ControlModel::SboEnhanced)
                {
                    continue;
                }
                let (mut ls, mut rs, mut lu, mut ru) =
                    (Storage::new(), Storage::new(), Upper::new(), Upper::new());
                let (mut left, mut right) = (
                    client(&mut ls, &mut lu, true),
                    server(&mut rs, &mut ru, true),
                );
                connect(&mut left, &mut right, true);
                let mut operations = [MmsOperationSlot::EMPTY; 1];
                let typed = BorrowedMmsClient::new_with_invoke_sequence(
                    left,
                    &mut operations,
                    CallerMmsInvokeSequence::new(7),
                )
                .unwrap();
                let mut item = [0xa5; 64];
                let client =
                    CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
                let boolean = BorrowedTypeDescription::Boolean;
                let integer = BorrowedTypeDescription::Integer(8);
                let unsigned = BorrowedTypeDescription::Unsigned(8);
                let octets = BorrowedTypeDescription::OctetString(-64);
                let time = BorrowedTypeDescription::UtcTime;
                let origin_fields = [
                    BorrowedTypeComponent {
                        name: Some(b"orCat"),
                        description: BorrowedType::from_node(&integer),
                    },
                    BorrowedTypeComponent {
                        name: Some(b"orIdent"),
                        description: BorrowedType::from_node(&octets),
                    },
                ];
                let origin_schema = BorrowedTypeDescription::Structure(
                    BorrowedTypeComponents::from_slice(&origin_fields),
                );
                let fields = [
                    BorrowedTypeComponent {
                        name: Some(b"ctlVal"),
                        description: BorrowedType::from_node(&boolean),
                    },
                    BorrowedTypeComponent {
                        name: Some(b"origin"),
                        description: BorrowedType::from_node(&origin_schema),
                    },
                    BorrowedTypeComponent {
                        name: Some(b"ctlNum"),
                        description: BorrowedType::from_node(&unsigned),
                    },
                    BorrowedTypeComponent {
                        name: Some(b"T"),
                        description: BorrowedType::from_node(&time),
                    },
                    BorrowedTypeComponent {
                        name: Some(b"Test"),
                        description: BorrowedType::from_node(&boolean),
                    },
                    BorrowedTypeComponent {
                        name: Some(b"operTm"),
                        description: BorrowedType::from_node(&time),
                    },
                ];
                let schema =
                    BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&fields));
                let kind = BorrowedType::from_node(&schema);
                let command = CallerControlCommand {
                    value: BorrowedData::Boolean(true),
                    origin: ControlOrigin {
                        category: 3,
                        identifier: b"app",
                    },
                    timestamp: [1; 8],
                    operate_at: match (scheduled, mode) {
                        (true, _) => Some([2; 8]),
                        (false, 0) => Some([0, 0, 0, 0, 0, 0, 0, 0x80]),
                        _ => None,
                    },
                    test: false,
                    checks: ControlChecks::new(false, false),
                };
                let schemas = CallerControlSchemas {
                    operate: kind,
                    select_with_value: Some(kind),
                    cancel: Some(kind),
                    normal_sbo_token: Some(b"peer-selection-token"),
                };
                let mut report_value = [0u8; 512];
                let value = CallerControlCommand {
                    operate_at: None,
                    ..command
                }
                .payload_into(
                    CallerControlAttribute::Operate,
                    kind,
                    255,
                    false,
                    TypeLimits::default(),
                    DataLimits::default(),
                    &mut report_value,
                )
                .unwrap();
                let variables = [BorrowedVariableSpecification {
                    name: ObjectName::DomainSpecific {
                        domain_id: b"LD0",
                        item_id: b"CSWI1$CO$Pos$Oper",
                    },
                    alternate_access: None,
                }];
                let results = [BorrowedAccessResult::Success(value.value())];
                let mut report = [0u8; 512];
                let length = encode_information_report_into(
                    BorrowedInformationReport {
                        variables: BorrowedVariableAccess::ListOfVariables(
                            BorrowedVariables::from_slice(&variables),
                        ),
                        results: BorrowedAccessResults::from_slice(&results),
                    },
                    InformationReportLimits::default(),
                    &mut report,
                )
                .unwrap();
                let mut workspace = [0xa5; 512];
                let mut numbers = CallerControlNumbers::new(255).unwrap();
                let mut session = CallerControlSession::new(
                    client,
                    CallerControlReference::new("LD0/CSWI1.Pos").unwrap(),
                    model,
                    schemas,
                    command,
                    &mut workspace,
                    &mut numbers,
                    TypeLimits::default(),
                    DataLimits::default(),
                    50,
                )
                .unwrap();
                let sbo = matches!(model, ControlModel::SboNormal | ControlModel::SboEnhanced);
                let enhanced = matches!(
                    model,
                    ControlModel::DirectEnhanced | ControlModel::SboEnhanced
                );
                if sbo {
                    assert_eq!(
                        session.begin_operate::<Infallible>(1),
                        Err(CallerControlSessionError::State)
                    );
                    assert_eq!(session.begin_select::<Infallible>(1).unwrap(), 7);
                    assert_eq!(
                        control_session_ack(
                            &mut session,
                            &mut right,
                            model == ControlModel::SboNormal,
                            None,
                            false
                        )
                        .unwrap(),
                        CallerControlPhase::Selected
                    );
                }
                if mode == 2 {
                    assert_eq!(session.begin_cancel::<Infallible>(1, 100).unwrap(), 8);
                    assert_eq!(
                        control_session_ack(&mut session, &mut right, false, None, false).unwrap(),
                        CallerControlPhase::Cancelled
                    );
                    assert!(!session.recovery().selection_possible);
                    assert!(!session.recovery().outcome_possible);
                    let (client, _, recovery) = session.into_parts();
                    assert_eq!(numbers.next(), None);
                    assert_eq!(recovery.phase, CallerControlPhase::Cancelled);
                    assert_eq!(client.mms().pending_count(), 0);
                    assert_eq!(client.mms().invoke_sequence().unwrap().next_id(), Some(9));
                    continue;
                }
                assert_eq!(
                    session.begin_operate::<Infallible>(1).unwrap(),
                    if sbo { 8 } else { 7 }
                );
                let result = control_session_ack(
                    &mut session,
                    &mut right,
                    false,
                    enhanced.then_some(&report[..length]),
                    mode == 1,
                );
                if mode == 1 {
                    assert_eq!(result, Err(CallerControlSessionError::Denied(3)));
                    assert_eq!(session.phase(), CallerControlPhase::Failed);
                    assert!(session.recovery().outcome_possible);
                    assert_eq!(session.recovery().selection_possible, sbo);
                    assert_eq!(
                        session.recovery().termination,
                        enhanced.then_some(CommandTermination::Success)
                    );
                    let (client, _, recovery) = session.into_parts();
                    assert_eq!(numbers.next(), None);
                    assert_eq!(recovery.pending, None);
                    assert_eq!(client.mms().pending_count(), 0);
                    assert_eq!(
                        client.mms().invoke_sequence().unwrap().next_id(),
                        Some(if sbo { 9 } else { 8 })
                    );
                    continue;
                }
                let phase = result.unwrap();
                if scheduled && !enhanced {
                    assert_eq!(phase, CallerControlPhase::Scheduled);
                    assert!(session.recovery().outcome_possible);
                    session.acknowledge_scheduled_outcome().unwrap();
                } else {
                    assert_eq!(phase, CallerControlPhase::Complete);
                }
                assert_eq!(session.phase(), CallerControlPhase::Complete);
                assert!(!session.recovery().outcome_possible);
                assert_eq!(session.recovery().command_number, Some(255));
                let (client, _, recovery) = session.into_parts();
                assert_eq!(numbers.next(), None);
                assert_eq!(client.mms().pending_count(), 0);
                assert_eq!(recovery.phase, CallerControlPhase::Complete);
                assert_eq!(
                    client.mms().invoke_sequence().unwrap().next_id(),
                    Some(if sbo { 9 } else { 8 })
                );
            }
        }
    }
}

fn control_discovery_step(
    discovery: &mut openiec61850_mms::caller_ied::control::CallerControlDiscovery<
        '_,
        '_,
        '_,
        '_,
        '_,
        '_,
    >,
    server: &mut BorrowedMmsRunner<'_, '_>,
    model: i64,
    schema: openiec61850_mms::variable_access::type_description::BorrowedType<'_>,
) -> Result<
    openiec61850_mms::caller_ied::control::CallerControlDiscoveryPhase,
    openiec61850_mms::caller_ied::control::CallerControlDiscoveryError<Infallible>,
> {
    use openiec61850_mms::{caller_ied::control::*, variable_access::type_description::*};
    let phase = discovery.phase();
    let id = discovery.advance::<Infallible>(1).unwrap().unwrap();
    let mut capture = SubscriptionTransmit(Wire {
        chunk: 1,
        ..Default::default()
    });
    loop {
        let turn = discovery.poll_next(&mut capture, context()).unwrap();
        assert!(turn.event.is_none());
        if turn.io.transmit == TpktTransmitStatus::Idle {
            break;
        }
    }
    let BorrowedMmsEvent::Data(data) = event(server, &mut capture.0) else {
        panic!()
    };
    let mut output = [0u8; 512];
    let length = if phase == CallerControlDiscoveryPhase::Model {
        let (invoke, request) = decode_read_request_borrowed(data).unwrap();
        assert_eq!(invoke, id);
        let BorrowedVariableAccess::ListOfVariables(variables) = request.variables else {
            panic!()
        };
        assert_eq!(
            variables.iter().next().unwrap().name,
            ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: b"CSWI1$CF$Pos$ctlModel"
            }
        );
        encode_read_response_into(
            id,
            BorrowedAccessResults::from_slice(&[BorrowedAccessResult::Success(
                BorrowedData::Integer(model),
            )]),
            &mut output,
        )
        .unwrap()
    } else {
        let suffix = match phase {
            CallerControlDiscoveryPhase::Operate => "Oper",
            CallerControlDiscoveryPhase::SelectWithValue => "SBOw",
            CallerControlDiscoveryPhase::Cancel => "Cancel",
            _ => panic!(),
        };
        let item = format!("CSWI1$CO$Pos${suffix}");
        assert_eq!(
            decode_request(data, TypeLimits::default()).unwrap(),
            (
                id,
                ObjectName::DomainSpecific {
                    domain_id: b"LD0",
                    item_id: item.as_bytes()
                }
            )
        );
        encode_response_into(
            id,
            BorrowedVariableAttributes {
                deletable: false,
                description: schema,
            },
            TypeLimits::default(),
            &mut output,
        )
        .unwrap()
    };
    server.queue_data::<Infallible>(&output[..length]).unwrap();
    let mut wire = drain(server, 1);
    loop {
        if let Some(event) = discovery.poll_next(&mut wire, context()).unwrap().event {
            assert!(matches!(event, BorrowedMmsEvent::Data(_)));
            break;
        }
    }
    discovery.accept_response::<Infallible>(1, MmsResponseLimits::default())
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep the complete atomic scenario and its ordering checks together"
)]
fn caller_control_discovery_retains_each_model_profile_and_attaches_original_command_session() {
    use openiec61850_mms::{caller_ied::control::*, variable_access::type_description::*};
    for (model_value, model) in [
        (1, ControlModel::DirectNormal),
        (2, ControlModel::SboNormal),
        (3, ControlModel::DirectEnhanced),
        (4, ControlModel::SboEnhanced),
    ] {
        for discover_cancel in [false, true] {
            let (mut ls, mut rs, mut lu, mut ru) =
                (Storage::new(), Storage::new(), Upper::new(), Upper::new());
            let (mut left, mut right) = (
                client(&mut ls, &mut lu, true),
                server(&mut rs, &mut ru, true),
            );
            connect(&mut left, &mut right, true);
            let mut operations = [MmsOperationSlot::EMPTY; 1];
            let typed = BorrowedMmsClient::new_with_invoke_sequence(
                left,
                &mut operations,
                CallerMmsInvokeSequence::new(7),
            )
            .unwrap();
            let mut item = [0xa5; 64];
            let client =
                CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
            let mut oper = [0xa5; 512];
            let mut select = [0xb6; 512];
            let mut cancel = [0xc7; 512];
            let storage = CallerControlMetadataStorage {
                operate: &mut oper,
                select_with_value: &mut select,
                cancel: &mut cancel,
            };
            let limits = CallerControlDiscoveryLimits {
                types: TypeLimits::default(),
                data: DataLimits::default(),
                max_pdu_bytes: 1536,
            };
            let mut discovery = CallerControlDiscovery::new(
                client,
                CallerControlReference::new("LD0/CSWI1.Pos").unwrap(),
                storage,
                limits,
                discover_cancel,
                50,
            )
            .unwrap();
            {
                let boolean = BorrowedTypeDescription::Boolean;
                let integer = BorrowedTypeDescription::Integer(8);
                let unsigned = BorrowedTypeDescription::Unsigned(8);
                let octets = BorrowedTypeDescription::OctetString(-64);
                let time = BorrowedTypeDescription::UtcTime;
                let origin_fields = [
                    BorrowedTypeComponent {
                        name: Some(b"orCat"),
                        description: BorrowedType::from_node(&integer),
                    },
                    BorrowedTypeComponent {
                        name: Some(b"orIdent"),
                        description: BorrowedType::from_node(&octets),
                    },
                ];
                let origin_schema = BorrowedTypeDescription::Structure(
                    BorrowedTypeComponents::from_slice(&origin_fields),
                );
                let fields = [
                    BorrowedTypeComponent {
                        name: Some(b"ctlVal"),
                        description: BorrowedType::from_node(&boolean),
                    },
                    BorrowedTypeComponent {
                        name: Some(b"origin"),
                        description: BorrowedType::from_node(&origin_schema),
                    },
                    BorrowedTypeComponent {
                        name: Some(b"ctlNum"),
                        description: BorrowedType::from_node(&unsigned),
                    },
                    BorrowedTypeComponent {
                        name: Some(b"T"),
                        description: BorrowedType::from_node(&time),
                    },
                    BorrowedTypeComponent {
                        name: Some(b"Test"),
                        description: BorrowedType::from_node(&boolean),
                    },
                ];
                let schema =
                    BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&fields));
                while discovery.phase() != CallerControlDiscoveryPhase::Complete {
                    control_discovery_step(
                        &mut discovery,
                        &mut right,
                        model_value,
                        BorrowedType::from_node(&schema),
                    )
                    .unwrap();
                }
            } // Source metadata nodes gone; retained profile must remain valid.
            assert!(discovery.retained_bytes() > 0);
            assert_eq!(discovery.client().mms().pending_count(), 0);
            let first_command = discovery
                .client()
                .mms()
                .invoke_sequence()
                .unwrap()
                .next_id()
                .unwrap();
            assert_eq!(
                first_command,
                9 + u32::from(model == ControlModel::SboEnhanced) + u32::from(discover_cancel)
            );
            let Ok(result) = discovery.into_result() else {
                panic!()
            };
            let profile = result.profile();
            assert_eq!(profile.model, model);
            assert_eq!(
                profile.select_with_value.is_some(),
                model == ControlModel::SboEnhanced
            );
            assert_eq!(profile.cancel.is_some(), discover_cancel);
            let command = CallerControlCommand {
                value: BorrowedData::Boolean(true),
                origin: ControlOrigin {
                    category: 3,
                    identifier: b"app",
                },
                timestamp: [1; 8],
                operate_at: None,
                test: false,
                checks: ControlChecks::new(false, false),
            };
            let mut workspace = [0xa5; 512];
            let mut numbers = CallerControlNumbers::new(255).unwrap();
            let mut session = result
                .into_session(
                    command,
                    Some(b"peer-selection-token"),
                    &mut workspace,
                    &mut numbers,
                    100,
                )
                .unwrap();
            let sbo = matches!(model, ControlModel::SboNormal | ControlModel::SboEnhanced);
            if sbo {
                assert_eq!(
                    session.begin_select::<Infallible>(1).unwrap(),
                    first_command
                );
                control_session_ack(
                    &mut session,
                    &mut right,
                    model == ControlModel::SboNormal,
                    None,
                    false,
                )
                .unwrap();
            }
            assert_eq!(
                session.begin_operate::<Infallible>(1).unwrap(),
                first_command + u32::from(sbo)
            );
            control_session_ack(&mut session, &mut right, false, None, false).unwrap();
            let enhanced = matches!(
                model,
                ControlModel::DirectEnhanced | ControlModel::SboEnhanced
            );
            assert_eq!(
                session.phase(),
                if enhanced {
                    CallerControlPhase::AwaitTermination
                } else {
                    CallerControlPhase::Complete
                }
            );
            if enhanced {
                session.abandon::<Infallible>().unwrap();
            }
            let (client, _, recovery) = session.into_parts();
            assert_eq!(numbers.next(), None);
            assert_eq!(client.mms().pending_count(), 0);
            assert_eq!(recovery.outcome_possible, enhanced);
        }
    }
}
#[test]
fn caller_control_discovery_unknown_model_and_metadata_quota_failure_preserve_regions() {
    use openiec61850_mms::{caller_ied::control::*, variable_access::type_description::*};
    for unknown in [false, true] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut operations = [MmsOperationSlot::EMPTY; 1];
        let typed = BorrowedMmsClient::new_with_invoke_sequence(
            left,
            &mut operations,
            CallerMmsInvokeSequence::new(7),
        )
        .unwrap();
        let mut item = [0xa5; 64];
        let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
        let mut oper = [0xa5; 512];
        let mut select = [];
        let mut cancel = [];
        let storage = CallerControlMetadataStorage {
            operate: &mut oper,
            select_with_value: &mut select,
            cancel: &mut cancel,
        };
        let limits = CallerControlDiscoveryLimits {
            types: TypeLimits::default(),
            data: DataLimits::default(),
            max_pdu_bytes: 1,
        };
        let mut discovery = CallerControlDiscovery::new(
            client,
            CallerControlReference::new("LD0/CSWI1.Pos").unwrap(),
            storage,
            limits,
            false,
            50,
        )
        .unwrap();
        let boolean = BorrowedTypeDescription::Boolean;
        if unknown {
            assert_eq!(
                control_discovery_step(
                    &mut discovery,
                    &mut right,
                    0,
                    BorrowedType::from_node(&boolean)
                ),
                Err(CallerControlDiscoveryError::Profile(
                    CallerControlError::Model
                ))
            );
        } else {
            control_discovery_step(
                &mut discovery,
                &mut right,
                1,
                BorrowedType::from_node(&boolean),
            )
            .unwrap();
            let fields = [b"ctlVal".as_slice(), b"origin", b"ctlNum", b"T", b"Test"].map(|name| {
                BorrowedTypeComponent {
                    name: Some(name),
                    description: BorrowedType::from_node(&boolean),
                }
            });
            let schema =
                BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&fields));
            assert_eq!(
                control_discovery_step(
                    &mut discovery,
                    &mut right,
                    1,
                    BorrowedType::from_node(&schema)
                ),
                Err(CallerControlDiscoveryError::Profile(
                    CallerControlError::Capacity
                ))
            );
        }
        assert_eq!(discovery.phase(), CallerControlDiscoveryPhase::Failed);
        assert_eq!(discovery.pending(), None);
        assert_eq!(discovery.retained_bytes(), 0);
        let (client, storage, _, _) = discovery.into_parts();
        assert_eq!(client.mms().pending_count(), 0);
        assert_eq!(storage.operate, [0xa5; 512]);
        assert_eq!(
            client.mms().invoke_sequence().unwrap().next_id(),
            Some(if unknown { 8 } else { 9 })
        );
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep the complete atomic scenario and its ordering checks together"
)]
fn caller_sgcb_packed_read_and_explicit_commands_preserve_original_invoke_sequence() {
    use openiec61850_mms::caller_ied::settings::*;
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut operations = [MmsOperationSlot::EMPTY; 5];
    let typed = BorrowedMmsClient::new_with_invoke_sequence(
        left,
        &mut operations,
        CallerMmsInvokeSequence::new(7),
    )
    .unwrap();
    let mut small_item = [0xa5; 64];
    let mut client =
        CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut small_item);
    let reference = CallerSettingGroupReference::new("LD0/LLN0.SGCB").unwrap();
    assert!(matches!(
        client.read_setting_group::<Infallible>(reference, true, 50),
        Err(CallerIedClientError::Reference(
            ReferenceSliceError::BufferTooSmall { .. }
        ))
    ));
    assert_eq!(client.mms().invoke_sequence().unwrap().next_id(), Some(7));
    let (typed, item) = client.into_parts();
    assert_eq!(item, [0xa5; 64]);
    let mut item = [0xa5; 512];
    let mut client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
    assert_eq!(
        client.command_setting_group::<Infallible>(reference, SettingGroupCommand::Activate(0), 50),
        Err(CallerIedClientError::SettingGroup(SettingGroupError::Range))
    );
    assert_eq!(
        client.command_setting_group::<Infallible>(
            reference,
            SettingGroupCommand::SelectEdit(0),
            50
        ),
        Err(CallerIedClientError::SettingGroup(SettingGroupError::Range))
    );
    assert_eq!(client.mms().invoke_sequence().unwrap().next_id(), Some(7));
    assert_eq!(
        client
            .read_setting_group::<Infallible>(reference, true, 50)
            .unwrap(),
        7
    );
    let mut wire = drain_acse(client.mms_mut().acse_mut(), 1);
    let BorrowedMmsEvent::Data(data) = event(&mut right, &mut wire) else {
        panic!()
    };
    let (id, request) = decode_read_request_borrowed(data).unwrap();
    assert_eq!(id, 7);
    let BorrowedVariableAccess::ListOfVariables(variables) = request.variables else {
        panic!()
    };
    assert_eq!(variables.iter().len(), 6);
    for (variable, suffix) in variables
        .iter()
        .zip(["NumOfSG", "ActSG", "EditSG", "CnfEdit", "LActTm", "ResvTms"])
    {
        let name = format!("LLN0$SP$SGCB${suffix}");
        assert_eq!(
            variable.name,
            ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: name.as_bytes()
            }
        );
    }
    let status = [
        BorrowedAccessResult::Success(BorrowedData::Unsigned(4)),
        BorrowedAccessResult::Success(BorrowedData::Unsigned(1)),
        BorrowedAccessResult::Success(BorrowedData::Unsigned(0)),
        BorrowedAccessResult::Success(BorrowedData::Boolean(false)),
        BorrowedAccessResult::Success(BorrowedData::UtcTime(&[0; 8])),
        BorrowedAccessResult::Success(BorrowedData::Unsigned(30)),
    ];
    let mut output = [0u8; 256];
    let length =
        encode_read_response_into(7, BorrowedAccessResults::from_slice(&status), &mut output)
            .unwrap();
    right.queue_data::<Infallible>(&output[..length]).unwrap();
    let mut wire = drain(&mut right, 1);
    loop {
        if let Some(event) = client.poll_next(&mut wire, context()).unwrap().event {
            assert!(matches!(event, BorrowedMmsEvent::Data(_)));
            break;
        }
    }
    let response = client
        .accept_response::<Infallible>(1, MmsResponseLimits::default())
        .unwrap();
    let BorrowedMmsResponseValue::Read(values) = response.value else {
        panic!()
    };
    assert_eq!(
        SettingGroupStatus::from_borrowed(values, true)
            .unwrap()
            .number_of_groups,
        4
    );
    assert_eq!(client.mms().pending_count(), 0);
    for (index, (command, suffix, value)) in [
        (
            SettingGroupCommand::Activate(2),
            "ActSG",
            BorrowedData::Unsigned(2),
        ),
        (
            SettingGroupCommand::SelectEdit(3),
            "EditSG",
            BorrowedData::Unsigned(3),
        ),
        (
            SettingGroupCommand::ConfirmEdit,
            "CnfEdit",
            BorrowedData::Boolean(true),
        ),
        (
            SettingGroupCommand::CancelEdit,
            "EditSG",
            BorrowedData::Unsigned(0),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let expected_id = 8 + u32::try_from(index).unwrap();
        assert_eq!(
            client
                .command_setting_group::<Infallible>(reference, command, 50)
                .unwrap(),
            expected_id
        );
        let mut wire = drain_acse(client.mms_mut().acse_mut(), 1);
        let BorrowedMmsEvent::Data(data) = event(&mut right, &mut wire) else {
            panic!()
        };
        let (id, request) = decode_write_request_borrowed(data).unwrap();
        assert_eq!(id, expected_id);
        let BorrowedVariableAccess::ListOfVariables(variables) = request.variables else {
            panic!()
        };
        let name = format!("LLN0$SP$SGCB${suffix}");
        assert_eq!(
            variables.iter().next().unwrap().name,
            ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: name.as_bytes()
            }
        );
        assert_eq!(request.values.iter().next(), Some(value));
        assert_eq!(
            client.mms().pending_operation(id),
            Some(MmsOperation::Write { expected_count: 1 })
        );
    }
    assert_eq!(client.mms().pending_operation(7), None);
    assert_eq!(client.mms().pending_count(), 4);
    assert_eq!(client.mms().invoke_sequence().unwrap().next_id(), Some(12));
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep the complete atomic scenario and its ordering checks together"
)]
fn setting_session_response(
    session: &mut openiec61850_mms::caller_ied::settings::CallerSettingGroupSession<
        '_,
        '_,
        '_,
        '_,
        '_,
    >,
    server: &mut BorrowedMmsRunner<'_, '_>,
    edit_group: u64,
    reservation: bool,
    deny: bool,
) -> Result<
    openiec61850_mms::caller_ied::settings::CallerSettingGroupPhase,
    openiec61850_mms::caller_ied::settings::CallerSettingGroupSessionError<Infallible>,
> {
    setting_session_profile(
        session,
        server,
        edit_group,
        reservation,
        deny,
        SettingSessionReply::default(),
    )
}
#[derive(Clone, Copy)]
struct SettingSessionReply {
    groups: u64,
    negative: bool,
    response_id: Option<u32>,
    now: u64,
}
impl Default for SettingSessionReply {
    fn default() -> Self {
        Self {
            groups: 4,
            negative: false,
            response_id: None,
            now: 1,
        }
    }
}
#[allow(
    clippy::too_many_lines,
    reason = "Shared fixture validates exact read/write mapping before injecting lifecycle response faults"
)]
fn setting_session_profile(
    session: &mut openiec61850_mms::caller_ied::settings::CallerSettingGroupSession<
        '_,
        '_,
        '_,
        '_,
        '_,
    >,
    server: &mut BorrowedMmsRunner<'_, '_>,
    edit_group: u64,
    reservation: bool,
    deny: bool,
    profile: SettingSessionReply,
) -> Result<
    openiec61850_mms::caller_ied::settings::CallerSettingGroupPhase,
    openiec61850_mms::caller_ied::settings::CallerSettingGroupSessionError<Infallible>,
> {
    use openiec61850_mms::caller_ied::settings::*;
    let phase = session.phase();
    let id = session.recovery().pending.unwrap();
    let mut capture = SubscriptionTransmit(Wire {
        chunk: 1,
        ..Default::default()
    });
    loop {
        let turn = session.poll_next(&mut capture, context()).unwrap();
        assert!(turn.event.is_none());
        if turn.io.transmit == TpktTransmitStatus::Idle {
            break;
        }
    }
    let BorrowedMmsEvent::Data(data) = event(server, &mut capture.0) else {
        panic!()
    };
    let mut output = [0u8; 256];
    let length = if matches!(
        phase,
        CallerSettingGroupPhase::Checking
            | CallerSettingGroupPhase::VerifyingSelection
            | CallerSettingGroupPhase::VerifyingConfirmation
            | CallerSettingGroupPhase::VerifyingRelease
    ) {
        let (invoke, request) = decode_read_request_borrowed(data).unwrap();
        assert_eq!(invoke, id);
        let BorrowedVariableAccess::ListOfVariables(variables) = request.variables else {
            panic!()
        };
        let count = if reservation { 6 } else { 5 };
        let fields = ["NumOfSG", "ActSG", "EditSG", "CnfEdit", "LActTm", "ResvTms"];
        assert_eq!(variables.iter().len(), count);
        for (variable, field) in variables.iter().zip(fields[..count].iter()) {
            let item = format!("LLN0$SP$SGCB${field}");
            assert_eq!(
                variable.name,
                ObjectName::DomainSpecific {
                    domain_id: b"LD0",
                    item_id: item.as_bytes()
                }
            );
            assert!(variable.alternate_access.is_none());
        }
        let ok = BorrowedAccessResult::Success;
        let values = [
            ok(BorrowedData::Unsigned(profile.groups)),
            ok(BorrowedData::Unsigned(1)),
            ok(BorrowedData::Unsigned(edit_group)),
            ok(BorrowedData::Boolean(false)),
            ok(BorrowedData::UtcTime(&[0; 8])),
            ok(BorrowedData::Unsigned(30)),
        ];
        encode_read_response_into(
            id,
            BorrowedAccessResults::from_slice(&values[..count]),
            &mut output,
        )
        .unwrap()
    } else {
        let (invoke, request) = decode_write_request_borrowed(data).unwrap();
        assert_eq!(invoke, id);
        let BorrowedVariableAccess::ListOfVariables(variables) = request.variables else {
            panic!()
        };
        assert_eq!(variables.iter().len(), 1);
        let (item, value) = match phase {
            CallerSettingGroupPhase::Selecting => {
                (b"LLN0$SP$SGCB$EditSG".as_slice(), BorrowedData::Unsigned(2))
            }
            CallerSettingGroupPhase::Writing => (
                b"PTOC1$SE$Str$setVal".as_slice(),
                BorrowedData::Unsigned(17),
            ),
            CallerSettingGroupPhase::Confirming => (
                b"LLN0$SP$SGCB$CnfEdit".as_slice(),
                BorrowedData::Boolean(true),
            ),
            CallerSettingGroupPhase::Releasing => {
                (b"LLN0$SP$SGCB$EditSG".as_slice(), BorrowedData::Unsigned(0))
            }
            _ => panic!(),
        };
        assert_eq!(
            variables.iter().next().unwrap().name,
            ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: item
            }
        );
        assert_eq!(request.values.iter().next(), Some(value));
        encode_write_response_into(
            profile.response_id.unwrap_or(id),
            &[if deny {
                WriteResult::Failure(3)
            } else {
                WriteResult::Success
            }],
            &mut output,
        )
        .unwrap()
    };
    let length = if profile.negative {
        use openiec61850_mms::error_pdu::*;
        encode_confirmed_error_into(
            ConfirmedErrorPdu {
                invoke_id: profile.response_id.unwrap_or(id),
                modifier_position: None,
                service_error: ServiceError {
                    error_class: ErrorClass { class: 7, value: 3 },
                    additional_code: None,
                    additional_description: None,
                    service_specific_information: None,
                },
            },
            ErrorPduLimits::default(),
            &mut output,
        )
        .unwrap()
    } else {
        length
    };
    server.queue_data::<Infallible>(&output[..length]).unwrap();
    let mut wire = drain(server, 1);
    loop {
        if let Some(event) = session.poll_next(&mut wire, context()).unwrap().event {
            assert!(matches!(event, BorrowedMmsEvent::Data(_)));
            break;
        }
    }
    session.accept_response::<Infallible>(profile.now, MmsResponseLimits::default())
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One original association exercises edit readback, two Confirm-release profiles and uncertain outcomes"
)]
fn caller_setting_session_preserves_edit_lifecycle_and_confirm_release_readback() {
    use openiec61850_mms::caller_ied::settings::*;
    for mode in 0..7 {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut operations = [MmsOperationSlot::EMPTY; 1];
        let typed = BorrowedMmsClient::new_with_invoke_sequence(
            left,
            &mut operations,
            CallerMmsInvokeSequence::new(7),
        )
        .unwrap();
        let mut item = [0xa5; 512];
        let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
        let reservation = mode % 2 == 0;
        let mut session = CallerSettingGroupSession::new(
            client,
            CallerSettingGroupReference::new("LD0/LLN0.SGCB").unwrap(),
            2,
            reservation,
            1,
            50,
        )
        .unwrap();
        assert_eq!(session.advance::<Infallible>(1).unwrap(), 7);
        let result = setting_session_response(
            &mut session,
            &mut right,
            if mode == 5 { 3 } else { 0 },
            reservation,
            false,
        );
        if mode == 5 {
            assert_eq!(result, Err(CallerSettingGroupSessionError::Selection));
            assert!(!session.recovery().selection_possible);
            assert_eq!(
                session.client().mms().invoke_sequence().unwrap().next_id(),
                Some(8)
            );
            continue;
        }
        assert_eq!(result.unwrap(), CallerSettingGroupPhase::Selecting);
        assert_eq!(session.advance::<Infallible>(1).unwrap(), 8);
        assert_eq!(
            setting_session_response(&mut session, &mut right, 0, reservation, false).unwrap(),
            CallerSettingGroupPhase::VerifyingSelection
        );
        assert_eq!(session.advance::<Infallible>(1).unwrap(), 9);
        let result = setting_session_response(
            &mut session,
            &mut right,
            if mode == 6 { 3 } else { 2 },
            reservation,
            false,
        );
        if mode == 6 {
            assert_eq!(result, Err(CallerSettingGroupSessionError::Selection));
            assert!(session.recovery().selection_possible);
            assert_eq!(
                session.client().mms().invoke_sequence().unwrap().next_id(),
                Some(10)
            );
            continue;
        }
        assert_eq!(result.unwrap(), CallerSettingGroupPhase::Editing);
        assert_eq!(
            session.begin_stage::<Infallible>(
                1,
                "OTHER/PTOC1.Str.setVal",
                None,
                BorrowedData::Unsigned(17)
            ),
            Err(CallerSettingGroupSessionError::Domain)
        );
        assert_eq!(session.recovery().writes_admitted, 0);
        assert_eq!(
            session.client().mms().invoke_sequence().unwrap().next_id(),
            Some(10)
        );
        assert_eq!(
            session
                .begin_stage::<Infallible>(
                    1,
                    "LD0/PTOC1.Str.setVal",
                    None,
                    BorrowedData::Unsigned(17)
                )
                .unwrap(),
            10
        );
        let result = setting_session_response(&mut session, &mut right, 2, reservation, mode == 3);
        assert_eq!(session.recovery().writes_admitted, 1);
        if mode == 3 {
            assert_eq!(result, Err(CallerSettingGroupSessionError::Denied(3)));
            assert!(session.recovery().staged_possible);
            session.abandon::<Infallible>().unwrap();
            assert_eq!(session.recovery().pending, None);
            assert_eq!(session.client().mms().pending_count(), 0);
            continue;
        }
        assert_eq!(result.unwrap(), CallerSettingGroupPhase::Editing);
        assert_eq!(
            session.begin_stage::<Infallible>(
                1,
                "LD0/PTOC1.Str.setVal",
                None,
                BorrowedData::Unsigned(17)
            ),
            Err(CallerSettingGroupSessionError::WriteLimit)
        );
        assert_eq!(
            session.client().mms().invoke_sequence().unwrap().next_id(),
            Some(11)
        );
        if mode == 2 {
            assert_eq!(session.begin_release::<Infallible>(1, 100).unwrap(), 11);
            assert_eq!(
                setting_session_response(&mut session, &mut right, 2, reservation, false).unwrap(),
                CallerSettingGroupPhase::VerifyingRelease
            );
        } else {
            assert_eq!(session.begin_confirm::<Infallible>(1).unwrap(), 11);
            if mode == 4 {
                assert_eq!(
                    session.accept_response::<Infallible>(50, MmsResponseLimits::default()),
                    Err(CallerSettingGroupSessionError::Deadline)
                );
                let (client, recovery) = session.into_parts();
                assert!(
                    recovery.selection_possible
                        && recovery.staged_possible
                        && recovery.confirmation_possible
                );
                assert!(!recovery.confirmed);
                assert_eq!(recovery.pending, None);
                assert_eq!(client.mms().pending_count(), 0);
                assert_eq!(client.mms().invoke_sequence().unwrap().next_id(), Some(12));
                continue;
            }
            assert_eq!(
                setting_session_response(&mut session, &mut right, 2, reservation, false).unwrap(),
                CallerSettingGroupPhase::VerifyingConfirmation
            );
            assert!(session.recovery().confirmed);
            assert!(!session.recovery().confirmation_possible);
        }
        assert_eq!(session.advance::<Infallible>(1).unwrap(), 12);
        let phase = setting_session_response(
            &mut session,
            &mut right,
            if mode == 1 { 2 } else { 0 },
            reservation,
            false,
        )
        .unwrap();
        if mode == 1 {
            assert_eq!(phase, CallerSettingGroupPhase::Confirmed);
            assert!(session.recovery().selection_possible);
            assert_eq!(session.begin_release::<Infallible>(1, 100).unwrap(), 13);
            assert_eq!(
                setting_session_response(&mut session, &mut right, 2, reservation, false).unwrap(),
                CallerSettingGroupPhase::VerifyingRelease
            );
            assert_eq!(session.advance::<Infallible>(1).unwrap(), 14);
            assert_eq!(
                setting_session_response(&mut session, &mut right, 0, reservation, false).unwrap(),
                CallerSettingGroupPhase::Complete
            );
        } else {
            assert_eq!(phase, CallerSettingGroupPhase::Complete);
        }
        let (client, recovery) = session.into_parts();
        assert!(!recovery.selection_possible && !recovery.staged_possible);
        assert_eq!(recovery.confirmed, mode != 2);
        assert_eq!(recovery.status.unwrap().active_group, 1);
        assert_eq!(recovery.status.unwrap().edit_group, 0);
        assert_eq!(client.mms().pending_count(), 0);
        assert_eq!(
            client.mms().invoke_sequence().unwrap().next_id(),
            Some(if mode == 1 { 15 } else { 13 })
        );
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Same-association selected SG/SE reads and checked staging preserve type/provenance and failure state"
)]
fn caller_setting_session_reads_selected_values_and_preflights_checked_staging() {
    use openiec61850_mms::{caller_ied::settings::*, variable_access::type_description::*};
    for mode in 0..4 {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut operations = [MmsOperationSlot::EMPTY; 1];
        let typed = BorrowedMmsClient::new_with_invoke_sequence(
            left,
            &mut operations,
            CallerMmsInvokeSequence::new(7),
        )
        .unwrap();
        let mut item = [0xa5; 512];
        let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
        let mut session = CallerSettingGroupSession::new(
            client,
            CallerSettingGroupReference::new("LD0/LLN0.SGCB").unwrap(),
            2,
            false,
            1,
            50,
        )
        .unwrap();
        session.advance::<Infallible>(1).unwrap();
        setting_session_response(&mut session, &mut right, 0, false, false).unwrap();
        session.advance::<Infallible>(1).unwrap();
        setting_session_response(&mut session, &mut right, 0, false, false).unwrap();
        session.advance::<Infallible>(1).unwrap();
        setting_session_response(&mut session, &mut right, 2, false, false).unwrap();
        let kind = BorrowedTypeDescription::Unsigned(8);
        let schema = CallerSettingValueSchema {
            description: BorrowedType::from_node(&kind),
            types: TypeLimits::default(),
            data: DataLimits::default(),
        };
        assert_eq!(
            session.begin_stage_checked::<Infallible>(
                1,
                "LD0/PTOC1.Str.setVal",
                None,
                BorrowedData::Unsigned(256),
                schema
            ),
            Err(CallerSettingGroupSessionError::Value)
        );
        assert_eq!(session.phase(), CallerSettingGroupPhase::Editing);
        assert_eq!(session.recovery().writes_admitted, 0);
        assert_eq!(
            session.client().mms().invoke_sequence().unwrap().next_id(),
            Some(10)
        );
        let class = if mode == 0 {
            CallerSettingValueClass::Committed
        } else {
            CallerSettingValueClass::Editing
        };
        let selection = Some(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::Index(2),
        ));
        assert_eq!(
            session.begin_read::<Infallible>(1, "OTHER/PTOC1.Str", class, selection),
            Err(CallerSettingGroupSessionError::Domain)
        );
        assert_eq!(
            session
                .begin_read::<Infallible>(1, "LD0/PTOC1.Str", class, selection)
                .unwrap(),
            10
        );
        assert_eq!(
            session.accept_response::<Infallible>(1, MmsResponseLimits::default()),
            Err(CallerSettingGroupSessionError::State)
        );
        assert_eq!(session.recovery().pending, Some(10));
        let mut capture = SubscriptionTransmit(Wire {
            chunk: 1,
            ..Default::default()
        });
        loop {
            let turn = session.poll_next(&mut capture, context()).unwrap();
            assert!(turn.event.is_none());
            if turn.io.transmit == TpktTransmitStatus::Idle {
                break;
            }
        }
        let BorrowedMmsEvent::Data(data) = event(&mut right, &mut capture.0) else {
            panic!()
        };
        let (id, request) = decode_read_request_borrowed(data).unwrap();
        assert_eq!(id, 10);
        let BorrowedVariableAccess::ListOfVariables(variables) = request.variables else {
            panic!()
        };
        let variable = variables.iter().next().unwrap();
        assert_eq!(
            variable.name,
            ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: if mode == 0 {
                    b"PTOC1$SG$Str"
                } else {
                    b"PTOC1$SE$Str"
                },
            }
        );
        assert_eq!(variable.alternate_access, selection);
        let mut output = [0u8; 128];
        let results = [if mode == 3 {
            BorrowedAccessResult::Failure(3)
        } else {
            BorrowedAccessResult::Success(BorrowedData::Unsigned(if mode == 2 { 256 } else { 17 }))
        }];
        let length =
            encode_read_response_into(10, BorrowedAccessResults::from_slice(&results), &mut output)
                .unwrap();
        right.queue_data::<Infallible>(&output[..length]).unwrap();
        let mut wire = drain(&mut right, 1);
        loop {
            if let Some(event) = session.poll_next(&mut wire, context()).unwrap().event {
                assert!(matches!(event, BorrowedMmsEvent::Data(_)));
                break;
            }
        }
        let mut inspected = false;
        let result = session.accept_read::<Infallible, _>(
            1,
            MmsResponseLimits::default(),
            Some(schema),
            |value| {
                inspected = true;
                let BorrowedData::Unsigned(value) = value else {
                    panic!()
                };
                value
            },
        );
        assert_eq!(session.recovery().pending, None);
        assert_eq!(session.client().mms().pending_count(), 0);
        assert_eq!(session.recovery().writes_admitted, 0);
        assert!(!session.recovery().staged_possible);
        assert!(session.recovery().selection_possible);
        if mode >= 2 {
            assert_eq!(
                result,
                Err(if mode == 2 {
                    CallerSettingGroupSessionError::Value
                } else {
                    CallerSettingGroupSessionError::Denied(3)
                })
            );
            assert!(!inspected);
            assert_eq!(session.phase(), CallerSettingGroupPhase::Failed);
            continue;
        }
        assert_eq!(result.unwrap(), 17);
        assert!(inspected);
        assert_eq!(session.phase(), CallerSettingGroupPhase::Editing);
        assert_eq!(
            session
                .begin_stage_checked::<Infallible>(
                    1,
                    "LD0/PTOC1.Str.setVal",
                    None,
                    BorrowedData::Unsigned(17),
                    schema
                )
                .unwrap(),
            11
        );
        assert_eq!(
            setting_session_response(&mut session, &mut right, 2, false, false).unwrap(),
            CallerSettingGroupPhase::Editing
        );
        assert_eq!(session.recovery().writes_admitted, 1);
        session.begin_release::<Infallible>(1, 100).unwrap();
        setting_session_response(&mut session, &mut right, 2, false, false).unwrap();
        session.advance::<Infallible>(1).unwrap();
        assert_eq!(
            setting_session_response(&mut session, &mut right, 0, false, false).unwrap(),
            CallerSettingGroupPhase::Complete
        );
        assert_eq!(
            session.client().mms().invoke_sequence().unwrap().next_id(),
            Some(14)
        );
    }
}

#[path = "caller_ied/setting_metadata.rs"]
mod setting_metadata;

#[path = "caller_ied/file_mutations.rs"]
mod file_mutations;
#[path = "caller_ied/log_queries.rs"]
mod log_queries;
#[path = "caller_ied/rcb_metadata.rs"]
mod rcb_metadata;
#[path = "caller_ied/setting_lifecycle.rs"]
mod setting_lifecycle;
#[path = "caller_ied/streaming_download.rs"]
mod streaming_download;
