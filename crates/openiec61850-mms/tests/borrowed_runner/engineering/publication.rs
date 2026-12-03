//! Actual connected runners and retained producers fence local model publication.
use super::*;
use openiec61850_mms::{
    caller_ied::{rcb::TriggerOptions, report::*},
    data::{BorrowedData, DataLimits},
    server::*,
    variable_access::{
        BorrowedAccessResult, BorrowedReadRequest, BorrowedVariableAccess, BorrowedVariables,
        ObjectName, VariableAccessLimits, type_description::*,
    },
};
const NAME: ObjectName<'static> = ObjectName::VmdSpecific(b"value");
fn row(bytes: &mut [u8], integer: bool) -> CallerMmsVariable<'static, 'static, '_> {
    const BOOLEAN: BorrowedTypeDescription<'static> = BorrowedTypeDescription::Boolean;
    const INTEGER: BorrowedTypeDescription<'static> = BorrowedTypeDescription::Integer(16);
    let kind = if integer { &INTEGER } else { &BOOLEAN };
    CallerMmsVariable::new(
        NAME,
        CallerMmsValue::attach(
            bytes,
            3,
            Some(BorrowedType::from_node(kind)),
            DataLimits::default(),
            TypeLimits::default(),
        )
        .unwrap(),
        true,
    )
}
fn observe(
    left: &mut BorrowedMmsRunner<'_, '_>,
    right: &mut BorrowedMmsRunner<'_, '_>,
    model: &CallerMmsModel<'_, '_, '_, '_>,
    id: u32,
    integer: bool,
) {
    let names = [NAME];
    let variables = BorrowedVariables::from_names(&names);
    left.queue_read::<Infallible>(
        id,
        50,
        BorrowedReadRequest {
            specification_with_result: false,
            variables: BorrowedVariableAccess::ListOfVariables(variables),
        },
        VariableAccessLimits::default(),
    )
    .unwrap();
    assert!(matches!(
        event(right, &mut drain(left, 1)),
        BorrowedMmsEvent::Data(_)
    ));
    let mut handler = |input: &[u8], output: &mut [u8]| -> Result<usize, Infallible> {
        let actual = decode_confirmed_request(input).unwrap().invoke_id;
        assert_eq!(actual, id);
        Ok(model
            .encode_read_response_into(actual, variables, CallerMmsReadLimits::default(), output)
            .unwrap())
    };
    right
        .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut handler)
        .unwrap();
    assert!(matches!(
        event(left, &mut drain(right, 1)),
        BorrowedMmsEvent::Data(_)
    ));
    let response = left
        .accept_received_read_response::<Infallible>(1, Some(1), VariableAccessLimits::default())
        .unwrap();
    assert_eq!(
        response.1.iter().next().unwrap(),
        BorrowedAccessResult::Success(if integer {
            BorrowedData::Integer(7)
        } else {
            BorrowedData::Boolean(true)
        })
    );
}
#[test]
fn original_connection_reads_published_model_and_row_reuse_advances_lineage() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut old_bytes = [0x83, 1, 0xff];
    let mut new_bytes = [0x85, 1, 7];
    let mut old_rows = [row(&mut old_bytes, false)];
    let mut new_rows = [row(&mut new_bytes, true)];
    let mut model = CallerMmsModel::attach(&mut old_rows, CallerMmsModelLimits::default()).unwrap();
    let mut candidate =
        CallerMmsModel::attach(&mut new_rows, CallerMmsModelLimits::default()).unwrap();
    assert!(model.enable_versioning(0).is_err());
    let original = model.enable_versioning(42).unwrap();
    assert_eq!(model.enable_versioning(42).unwrap(), original);
    assert!(model.enable_versioning(43).is_err());
    observe(&mut left, &mut right, &model, 1, false);
    assert_eq!(
        model.publish_drained(&mut candidate, &[], &[], 4),
        Err(CallerMmsModelPublicationError::Owners)
    );
    assert_eq!(model.version(), Some(original));
    assert_eq!(candidate.version(), None);
    {
        let lease = right.engineering_lease().unwrap();
        let published = model
            .publish_drained(&mut candidate, &[lease], &[], 4)
            .unwrap();
        assert_eq!(
            published,
            CallerMmsModelVersion {
                namespace: 42,
                generation: 2
            }
        );
    }
    observe(&mut left, &mut right, &model, 2, true);
    assert_eq!(candidate.version(), Some(original));
    // Reclaim the retired row buffer, attach a fresh candidate and publish it back at the same address.
    let mut reused =
        CallerMmsModel::attach(candidate.into_rows(), CallerMmsModelLimits::default()).unwrap();
    {
        let lease = right.engineering_lease().unwrap();
        assert_eq!(
            model
                .publish_drained(&mut reused, &[lease], &[], 4)
                .unwrap()
                .generation,
            3
        );
    }
    observe(&mut left, &mut right, &model, 3, false);
    assert_eq!(reused.version().unwrap().generation, 2);
    right.queue_data::<Infallible>(&[0xa3, 0]).unwrap();
    assert!(right.engineering_lease().is_err()); // Pending lower packets cannot be used as a drain proof.
}
fn header(class: ReportClass) -> CallerIedReportHeader<'static> {
    CallerIedReportHeader {
        report_id: "test",
        class,
        options: [0x40, 0],
        sequence: Some(0),
        timestamp: None,
        data_set: None,
        buffer_overflow: None,
        entry_id: None,
        configuration_revision: None,
        subsequence: None,
        more_segments: false,
        member_count: 1,
    }
}
#[test]
fn candidate_rows_cannot_relax_original_registration_quota_or_owner_bound() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut current_bytes = [0x83, 1, 0xff];
    let mut first_bytes = [0x85, 1, 7];
    let mut other_bytes = [0x83, 1, 0xff];
    let mut current_rows = [row(&mut current_bytes, false)];
    let (_, value, writable) = row(&mut other_bytes, false).into_parts();
    let mut new_rows = [
        row(&mut first_bytes, true),
        CallerMmsVariable::new(ObjectName::VmdSpecific(b"other"), value, writable),
    ];
    let mut model = CallerMmsModel::attach(
        &mut current_rows,
        CallerMmsModelLimits {
            max_variables: 1,
            ..CallerMmsModelLimits::default()
        },
    )
    .unwrap();
    let mut candidate =
        CallerMmsModel::attach(&mut new_rows, CallerMmsModelLimits::default()).unwrap();
    let lease = right.engineering_lease().unwrap();
    assert_eq!(
        model.publish_drained(&mut candidate, &[lease], &[], 1),
        Err(CallerMmsModelPublicationError::Namespace)
    );
    model.enable_versioning(7).unwrap();
    let lease = right.engineering_lease().unwrap();
    assert_eq!(
        model.publish_drained(&mut candidate, &[lease], &[], 0),
        Err(CallerMmsModelPublicationError::Owners)
    );
    let lease = right.engineering_lease().unwrap();
    assert!(matches!(
        model.publish_drained(&mut candidate, &[lease], &[], 1),
        Err(CallerMmsModelPublicationError::Model(_))
    ));
    assert_eq!(model.len(), 1);
    assert_eq!(candidate.len(), 2);
    assert_eq!(model.version().unwrap().generation, 1);
    assert_eq!(candidate.version(), None);
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "all original busy owner classes must refuse before changing either model or queue"
)]
fn retained_report_log_outbox_and_buffered_history_block_publication() {
    for case in 0..5 {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut old_bytes = [0x83, 1, 0xff];
        let mut new_bytes = [0x85, 1, 7];
        let mut old_rows = [row(&mut old_bytes, false)];
        let mut new_rows = [row(&mut new_bytes, true)];
        let mut model =
            CallerMmsModel::attach(&mut old_rows, CallerMmsModelLimits::default()).unwrap();
        let mut candidate =
            CallerMmsModel::attach(&mut new_rows, CallerMmsModelLimits::default()).unwrap();
        model.enable_versioning(7).unwrap();
        let mut change_bytes = [0; 16];
        let mut changes = [CallerMmsReportChangeSlot::new(None, &mut change_bytes)];
        let changes =
            CallerMmsReportChangeBuffer::attach(&mut changes, 0, DataLimits::default(), 1).unwrap();
        let mut report = CallerMmsReportRuntime::new(
            CallerMmsReportSampleConfig {
                class: if case == 4 {
                    ReportClass::Buffered
                } else {
                    ReportClass::Unbuffered
                },
                triggers: TriggerOptions::from_wire(0).unwrap(),
                integrity_period: None,
            },
            0,
            changes,
        )
        .unwrap();
        let owner = CallerMmsReportAssociation {
            id: 1,
            generation: 1,
        };
        report.reserve(owner).unwrap();
        if case == 0 {
            report.enable(owner, 0).unwrap();
        }
        if case == 4 {
            report.set_buffering(true, 0).unwrap();
            assert!(!report.clock().is_enabled());
        }
        let mut log = CallerMmsLogControl::new(1, TriggerOptions::from_wire(0).unwrap());
        if case == 1 {
            log.configure_batch(0, &[CallerMmsLogCommand::Enable(true)], 1)
                .unwrap();
        }
        let mut packet = [0; 256];
        let mut slots = [CallerReportOutboxSlot::new(&mut packet)];
        let mut outbox = CallerReportOutbox::new(
            &mut slots,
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
        let members = [CallerReportMember {
            index: 0,
            reference: None,
            value: BorrowedAccessResult::Success(BorrowedData::Boolean(true)),
            reason: None,
        }];
        if case == 2 {
            outbox
                .enqueue(
                    header(ReportClass::Unbuffered),
                    &members,
                    &mut [0],
                    0,
                    0,
                    50,
                )
                .unwrap();
        }
        let mut history_bytes = [0; 256];
        let mut history_slots = [CallerBrcbHistorySlot::new(&mut history_bytes)];
        let history = CallerBrcbHistory::new(
            &mut history_slots,
            1,
            CallerIedReportEncodeLimits::default(),
        )
        .unwrap();
        let mut buffered = CallerBrcbReportRuntime::new(history);
        if case == 3 {
            buffered
                .append(header(ReportClass::Buffered), &[0; 6], &members, &mut [0])
                .unwrap();
        }
        let consumers = [
            CallerMmsModelConsumer::Report(&report),
            CallerMmsModelConsumer::Log(&log),
            CallerMmsModelConsumer::Outbox(&outbox),
            CallerMmsModelConsumer::Buffered(&buffered),
        ];
        let lease = right.engineering_lease().unwrap();
        assert_eq!(
            model.publish_drained(&mut candidate, &[lease], &consumers, 4),
            Err(CallerMmsModelPublicationError::Consumer {
                index: if case == 4 { 0 } else { case }
            })
        );
        assert_eq!(model.get(NAME).unwrap().encoded(), &[0x83, 1, 0xff]);
        assert_eq!(candidate.get(NAME).unwrap().encoded(), &[0x85, 1, 7]);
        assert_eq!(model.version().unwrap().generation, 1);
        assert_eq!(candidate.version(), None);
        assert_eq!(outbox.is_empty(), case != 2);
        assert_eq!(buffered.history().is_empty(), case != 3);
        if case == 4 {
            report.set_buffering(false, 1).unwrap();
            let consumers = [CallerMmsModelConsumer::Report(&report)];
            let lease = right.engineering_lease().unwrap();
            assert_eq!(
                model
                    .publish_drained(&mut candidate, &[lease], &consumers, 4)
                    .unwrap()
                    .generation,
                2
            );
        }
    }
}
