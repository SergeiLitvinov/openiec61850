//! Shared transport-free original-ID/shape/quota/retirement contracts, independent scalar fixtures.
use openiec61850_mms::{
    caller_ied::{rcb::*, report::ReportClass},
    data::BorrowedData,
    variable_access::{
        BorrowedAccessResult, BorrowedAccessResults, BorrowedNamedVariableListAttributes,
        BorrowedVariableSpecification, BorrowedVariables, ObjectName, VariableAccessLimits,
        encode_get_named_variable_list_attributes_response_into, encode_read_response_into,
    },
};
fn config() -> CallerUrcbConfig<'static> {
    CallerUrcbConfig {
        report_id: "events",
        data_set: "LD0/LLN0$events",
        options: ReportOptions::from_wire([0x58, 0x80]).unwrap(),
        triggers: TriggerOptions::from_wire(0x44).unwrap(),
        buffer_time: 10,
        integrity_period: 1000,
    }
}
fn capture(bytes: usize) -> CallerRcbMetadataCapture {
    CallerRcbMetadataCapture::new(
        CallerRcbMetadataLimits {
            maximum_members: 2,
            maximum_response_bytes: bytes,
        },
        50,
    )
    .unwrap()
}
fn reference(class: ReportClass) -> CallerRcbReference<'static> {
    CallerRcbReference::new("LD0", "LLN0", "events", class).unwrap()
}
#[test]
fn four_acknowledged_observations_publish_only_complete_shared_profile() {
    for class in [ReportClass::Unbuffered, ReportClass::Buffered] {
        let mut c = capture(1024);
        let mut bytes = 0;
        let mut wire = [0; 256];
        for (id, value) in [
            (10, BorrowedData::VisibleString(b"events")),
            (11, BorrowedData::VisibleString(b"LD0/LLN0$events")),
            (12, BorrowedData::Unsigned(u64::from(u32::MAX))),
        ] {
            assert!(c.metadata().is_none());
            c.admit(id, 1).unwrap();
            assert_eq!(
                c.admit(id + 1, 1),
                Err(CallerRcbMetadataError::InvalidState)
            );
            let n = encode_read_response_into(
                id,
                BorrowedAccessResults::from_slice(&[BorrowedAccessResult::Success(value)]),
                &mut wire,
            )
            .unwrap();
            let ack = c
                .observe(
                    reference(class),
                    config(),
                    &wire[..n],
                    VariableAccessLimits::default(),
                )
                .unwrap();
            let stale = ack;
            assert_eq!(ack.invoke_id(), id);
            assert_eq!(ack.failure(), None);
            c.acknowledge(ack).unwrap();
            bytes += n;
            assert_eq!(c.accepted_response_bytes(), bytes);
            assert_eq!(
                c.acknowledge(stale),
                Err(CallerRcbMetadataError::InvalidState)
            );
        }
        assert_eq!(c.phase(), CallerRcbMetadataPhase::Members);
        assert!(c.attribute(reference(class)).is_none());
        assert_eq!(
            rcb_metadata_data_set(config(), 64).unwrap(),
            ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: b"LLN0$events"
            }
        );
        c.admit(13, 1).unwrap();
        let vars = [BorrowedVariableSpecification {
            name: ObjectName::VmdSpecific(b"value"),
            alternate_access: None,
        }; 2];
        let n = encode_get_named_variable_list_attributes_response_into(
            13,
            BorrowedNamedVariableListAttributes {
                deletable: false,
                variables: BorrowedVariables::from_slice(&vars),
            },
            VariableAccessLimits::default(),
            &mut wire,
        )
        .unwrap();
        let ack = c
            .observe(
                reference(class),
                config(),
                &wire[..n],
                VariableAccessLimits::default(),
            )
            .unwrap();
        c.acknowledge(ack).unwrap();
        assert_eq!(
            c.metadata(),
            Some(CallerRcbReportMetadata {
                configuration_revision: u32::MAX,
                member_count: 2
            })
        );
        assert!(c.check_deadline(100).is_ok());
        c.fail();
        assert!(c.metadata().is_none());
        assert_eq!(c.phase(), CallerRcbMetadataPhase::Failed);
    }
}
#[test]
fn wrong_ids_extra_scalars_and_whole_query_quota_preserve_original_pending_state() {
    for case in 0..4 {
        let mut c = capture(if case == 2 { 1 } else { 1024 });
        c.admit(10, 1).unwrap();
        let values = [BorrowedAccessResult::Success(BorrowedData::VisibleString(b"events")); 2];
        let mut wire = [0; 256];
        let n = encode_read_response_into(
            if case == 0 { 11 } else { 10 },
            BorrowedAccessResults::from_slice(&values[..if case == 1 { 2 } else { 1 }]),
            &mut wire,
        )
        .unwrap();
        let payload = if case == 3 {
            &wire[..n - 1]
        } else {
            &wire[..n]
        };
        assert!(
            c.observe(
                reference(ReportClass::Unbuffered),
                config(),
                payload,
                VariableAccessLimits::default()
            )
            .is_err()
        );
        assert_eq!(
            (c.phase(), c.pending(), c.accepted_response_bytes()),
            (CallerRcbMetadataPhase::ReportId, Some(10), 0)
        );
        assert_eq!(c.retire(11), Err(CallerRcbMetadataError::InvalidState));
        c.retire(10).unwrap();
        assert_eq!(
            (c.phase(), c.pending()),
            (CallerRcbMetadataPhase::Failed, None)
        );
    }
}
#[test]
fn definitive_access_and_configuration_failures_retire_only_preflighted_original_id() {
    for value in [
        BorrowedAccessResult::Failure(3),
        BorrowedAccessResult::Success(BorrowedData::VisibleString(b"other")),
    ] {
        let mut c = capture(1024);
        c.admit(10, 1).unwrap();
        let mut wire = [0; 256];
        let n =
            encode_read_response_into(10, BorrowedAccessResults::from_slice(&[value]), &mut wire)
                .unwrap();
        let ack = c
            .observe(
                reference(ReportClass::Unbuffered),
                config(),
                &wire[..n],
                VariableAccessLimits::default(),
            )
            .unwrap();
        assert_eq!(c.pending(), Some(10));
        let failure = ack.failure().unwrap();
        assert_eq!(c.acknowledge(ack), Err(failure));
        assert_eq!(
            (c.phase(), c.pending(), c.accepted_response_bytes()),
            (CallerRcbMetadataPhase::Failed, None, n)
        );
    }
}
#[test]
fn deadline_preserves_original_id_and_never_publishes_incomplete_identity() {
    let mut c = capture(1024);
    c.admit(10, 1).unwrap();
    assert_eq!(c.check_deadline(50), Err(CallerRcbMetadataError::Deadline));
    assert_eq!(c.pending(), Some(10));
    assert!(c.metadata().is_none());
    c.retire(10).unwrap();
    assert_eq!(c.pending(), None);
}
