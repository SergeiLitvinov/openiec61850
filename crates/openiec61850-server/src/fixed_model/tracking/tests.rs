//! Original completion-history scenarios for journal identity and interrupted uploads.
mod files;
mod vmd;
use super::*;
use crate::{
    authorization::{AuthenticationEvidence, DenyAll},
    files::{FileService, FileServiceLimits, MemoryFileStore, UploadAction},
    fixed_model::FixedModelLimits,
    logging::{LogLimits, LogStore},
};
use alloc::{borrow::ToOwned, boxed::Box};
use openiec61850_mms::{
    data::Data,
    journal::{JournalLimits, JournalQuery, encode_read_journal},
    variable_access::{
        ObjectName, VariableAccess, VariableSpecification, WriteRequest, encode_write_request,
    },
};

fn model() -> FixedMmsModel {
    let mut model = FixedMmsModel::new_variables(
        b"test",
        b"history",
        b"1",
        vec![],
        FixedModelLimits::default(),
    )
    .unwrap();
    model
        .enable_service_tracking(ServiceTrackingLimits::default())
        .unwrap();
    model
}
fn subject(owner: AssociationId) -> AuthorizationSubject<'static> {
    AuthorizationSubject {
        association: owner,
        principal: None,
        evidence: AuthenticationEvidence {
            acse: false,
            tls: false,
        },
    }
}

#[test]
fn no_match_data_set_delete_audits_requested_domain() {
    use openiec61850_mms::variable_access::{
        DeleteNamedVariableListRequest, DeleteScope, decode_delete_named_variable_list_response,
        encode_delete_named_variable_list_request,
    };
    let mut model = model();
    let owner = AssociationId(7);
    let mut request = Vec::new();
    encode_delete_named_variable_list_request(
        1,
        &DeleteNamedVariableListRequest {
            scope: DeleteScope::Domain,
            domain: Some(b"LD"),
            ..Default::default()
        },
        &mut request,
    )
    .unwrap();
    let reply = model.dispatch_association(&request, owner).unwrap();
    assert_eq!(
        decode_delete_named_variable_list_response(&reply)
            .unwrap()
            .1
            .number_deleted,
        0
    );
    let records = model
        .service_tracking()
        .unwrap()
        .query(0, Some(owner), 4)
        .unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].service, TrackedService::DataSet);
    assert_eq!(
        records[0].object_reference,
        "$MMS/DeleteNamedVariableList/domain/LD"
    );
    assert_eq!(records[0].result, ServiceResult::Success);
}

#[test]
fn discovery_audit_records_requested_scope_without_page_names_or_cursor() {
    use openiec61850_mms::services::{
        GetNameListRequest, ObjectClass, ObjectScope, encode_get_name_list_request,
    };
    let mut model = model();
    let owner = AssociationId(7);
    model
        .data_sets_mut()
        .define_dynamic(owner, "$AA/secret-result".into(), Vec::new())
        .unwrap();
    for (scope, denied) in [
        (ObjectScope::DomainSpecific(b"LD"), true),
        (ObjectScope::AssociationSpecific, false),
    ] {
        let mut request = Vec::new();
        encode_get_name_list_request(
            1,
            GetNameListRequest {
                object_class: ObjectClass::NamedVariableList,
                object_scope: scope,
                continue_after: Some(b"private-cursor"),
            },
            &mut request,
        )
        .unwrap();
        if denied {
            model
                .dispatch_authorized(&request, subject(owner), &DenyAll)
                .unwrap();
        } else {
            let reply = model.dispatch_association(&request, owner).unwrap();
            let (_, page) =
                openiec61850_mms::services::decode_get_name_list_response(&reply).unwrap();
            assert_eq!(page.identifiers, [b"secret-result"]);
        }
    }
    let records = model
        .service_tracking()
        .unwrap()
        .query(0, Some(owner), 4)
        .unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].object_reference, "$MMS/GetNameList/domain/LD");
    assert_eq!(
        records[0].result,
        ServiceResult::Failure {
            error_class: 7,
            error_code: 3
        }
    );
    assert_eq!(records[1].object_reference, "$MMS/GetNameList/association");
    assert_eq!(records[1].result, ServiceResult::Success);
}

#[test]
fn audit_does_not_classify_domain_component_or_denied_list_names_as_services() {
    use openiec61850_mms::variable_access::{
        ReadRequest, encode_read_request, type_description as codec,
    };

    let mut model = model();
    let owner = AssociationId(7);
    let name = ObjectName::DomainSpecific {
        domain_id: b"LD$CO$extension",
        item_id: b"LLN0$ST$object$LG$value",
    };
    let mut request = Vec::new();
    codec::encode_request(1, name, codec::TypeLimits::default(), &mut request).unwrap();
    model
        .dispatch_authorized(&request, subject(owner), &DenyAll)
        .unwrap();

    assert!(matches!(
        model.dispatch_for_connection(&request, owner, Some((subject(owner), &DenyAll)), 0),
        Err(FixedModelError::ResourceLimit("negative response bytes"))
    ));
    let list = ObjectName::DomainSpecific {
        domain_id: b"LD",
        item_id: b"LLN0$RP$named-list",
    };
    request.clear();
    encode_read_request(
        2,
        &ReadRequest {
            specification_with_result: false,
            variables: VariableAccess::VariableListName(list),
        },
        &mut request,
    )
    .unwrap();
    model
        .dispatch_authorized(&request, subject(owner), &DenyAll)
        .unwrap();
    assert!(matches!(
        model.dispatch_for_connection(&request, owner, Some((subject(owner), &DenyAll)), 0),
        Err(FixedModelError::ResourceLimit("negative response bytes"))
    ));
    request.clear();
    encode_write_request(
        3,
        &WriteRequest {
            variables: VariableAccess::VariableListName(list),
            values: vec![Data::Boolean(true)],
        },
        &mut request,
    )
    .unwrap();
    model
        .dispatch_authorized(&request, subject(owner), &DenyAll)
        .unwrap();
    assert!(matches!(
        model.dispatch_authorized_with_response_limit(&request, subject(owner), &DenyAll, 0),
        Err(FixedModelError::ResourceLimit("negative response bytes"))
    ));

    let records = model
        .service_tracking()
        .unwrap()
        .query(0, Some(owner), 6)
        .unwrap();
    assert_eq!(records.len(), 6);
    for (record, (service, reference)) in records.into_iter().zip([
        (
            TrackedService::Read,
            "LD$CO$extension/LLN0$ST$object$LG$value",
        ),
        (
            TrackedService::Read,
            "LD$CO$extension/LLN0$ST$object$LG$value",
        ),
        (TrackedService::Read, "LD/LLN0$RP$named-list"),
        (TrackedService::Read, "LD/LLN0$RP$named-list"),
        (TrackedService::Write, "LD/LLN0$RP$named-list"),
        (TrackedService::Write, "LD/LLN0$RP$named-list"),
    ]) {
        assert_eq!(record.service, service);
        assert_eq!(record.object_reference, reference);
        assert_eq!(
            record.result,
            ServiceResult::Failure {
                error_class: 7,
                error_code: 3
            }
        );
    }
}

#[test]
fn variable_schema_tracking_records_requested_identity_without_resolving_denied_names() {
    use openiec61850_mms::variable_access::type_description as codec;
    let mut model = model();
    model
        .add_log_control(b"LD", b"LLN0$LG$log", "", "", 0, 0)
        .unwrap();
    let owner = AssociationId(7);
    let limits = codec::TypeLimits::default();
    for (item, denied) in [
        (&b"LLN0$LG$log$IntgPd"[..], false),
        (&b"LLN0$LG$absent$IntgPd"[..], true),
    ] {
        let mut request = Vec::new();
        codec::encode_request(
            1,
            ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: item,
            },
            limits,
            &mut request,
        )
        .unwrap();
        if denied {
            model
                .dispatch_authorized(&request, subject(owner), &DenyAll)
                .unwrap();
        } else {
            model.dispatch_association(&request, owner).unwrap();
        }
    }
    let records = model
        .service_tracking()
        .unwrap()
        .query(0, Some(owner), 4)
        .unwrap();
    assert_eq!(records.len(), 2);
    assert!(
        records
            .iter()
            .all(|record| record.service == TrackedService::Log)
    );
    assert_eq!(records[0].object_reference, "LD/LLN0$LG$log$IntgPd");
    assert_eq!(records[0].result, ServiceResult::Success);
    assert_eq!(records[1].object_reference, "LD/LLN0$LG$absent$IntgPd");
    assert_eq!(
        records[1].result,
        ServiceResult::Failure {
            error_class: 7,
            error_code: 3
        }
    );
}

#[test]
fn batch_audit_does_not_reuse_a_success_for_an_item_without_a_result() {
    use openiec61850_mms::variable_access::encode_write_response;

    let mut model = model();
    let owner = AssociationId(7);
    let mut request = Vec::new();
    encode_write_request(
        1,
        &WriteRequest {
            variables: VariableAccess::ListOfVariables(vec![
                ObjectName::DomainSpecific {
                    domain_id: b"LD",
                    item_id: b"LLN0$ST$first",
                },
                ObjectName::DomainSpecific {
                    domain_id: b"LD",
                    item_id: b"LLN0$ST$second",
                },
            ]),
            values: vec![Data::Boolean(true), Data::Boolean(false)],
        },
        &mut request,
    )
    .unwrap();
    for results in [
        vec![WriteResult::Success, WriteResult::Failure(3)],
        vec![WriteResult::Success],
    ] {
        let mut reply = Vec::new();
        encode_write_response(1, &results, &mut reply);
        model.track_completion(&request, owner, &Ok(reply), Vec::new());
    }
    let records = model
        .service_tracking()
        .unwrap()
        .query(0, Some(owner), 4)
        .unwrap();
    assert_eq!(records.len(), 4);
    for (pair, (error_class, error_code)) in records.as_chunks::<2>().0.iter().zip([(7, 3), (4, 0)])
    {
        assert_eq!(pair[0].object_reference, "LD/LLN0$ST$first");
        assert_eq!(pair[0].result, ServiceResult::Success);
        assert_eq!(pair[1].object_reference, "LD/LLN0$ST$second");
        assert_eq!(
            pair[1].result,
            ServiceResult::Failure {
                error_class,
                error_code
            }
        );
    }
}

#[test]
fn selected_log_write_audits_exact_field_and_requires_leaf_permission() {
    use crate::authorization::{
        AuthorizationDecision, AuthorizationDenyReason, AuthorizationRequest,
    };
    struct DenyField;
    impl AuthorizationPolicy for DenyField {
        fn authorize(&self, request: AuthorizationRequest<'_>) -> AuthorizationDecision {
            if request.object_reference.ends_with("$IntgPd") {
                AuthorizationDecision::Deny(AuthorizationDenyReason::ExplicitDeny)
            } else {
                AuthorizationDecision::Permit
            }
        }
    }
    let mut model = model();
    model
        .add_log_control(b"LD", b"LLN0$LG$log", "", "", 0, 0)
        .unwrap();
    let owner = AssociationId(3);
    let mut wire = Vec::new();
    encode_write_request(
        1,
        &WriteRequest {
            variables: VariableAccess::ListOfVariableSpecifications(vec![VariableSpecification {
                name: ObjectName::DomainSpecific {
                    domain_id: b"LD",
                    item_id: b"LLN0$LG$log",
                },
                alternate_access: Some(super::super::AlternateAccess::Component(b"IntgPd")),
            }]),
            values: vec![Data::Unsigned(100)],
        },
        &mut wire,
    )
    .unwrap();
    let denied = model
        .dispatch_authorized(&wire, subject(owner), &DenyField)
        .unwrap();
    let written = model.dispatch_association(&wire, owner).unwrap();
    assert_eq!(
        openiec61850_mms::variable_access::decode_write_response(&denied)
            .unwrap()
            .1,
        [WriteResult::Failure(3)]
    );
    assert_eq!(
        openiec61850_mms::variable_access::decode_write_response(&written)
            .unwrap()
            .1,
        [WriteResult::Success]
    );
    let records = model
        .service_tracking()
        .unwrap()
        .query(0, Some(owner), 4)
        .unwrap();
    assert_eq!(records.len(), 2);
    assert!(
        records
            .iter()
            .all(|r| r.service == TrackedService::Log
                && r.object_reference == "LD/LLN0$LG$log$IntgPd")
    );
    assert_eq!(records[1].result, ServiceResult::Success);
}

#[test]
fn named_list_tracking_keeps_scope_and_service_family() {
    use openiec61850_mms::variable_access::{
        NamedVariableList, encode_define_named_variable_list_request,
        encode_get_named_variable_list_attributes_request,
    };
    let mut model = model();
    let owner = AssociationId(7);
    let name = ObjectName::AssociationSpecific(b"LLN0$CO$audit");
    let mut request = Vec::new();
    encode_define_named_variable_list_request(
        1,
        &NamedVariableList {
            name,
            variables: Vec::new(),
        },
        &mut request,
    )
    .unwrap();
    model.dispatch_association(&request, owner).unwrap();
    request.clear();
    encode_get_named_variable_list_attributes_request(2, name, &mut request).unwrap();
    model.dispatch_association(&request, owner).unwrap();
    model
        .dispatch_authorized(&request, subject(owner), &DenyAll)
        .unwrap();
    let records = model
        .service_tracking()
        .unwrap()
        .query(0, Some(owner), 4)
        .unwrap();
    assert_eq!(records.len(), 3);
    for record in &records {
        assert_eq!(record.service, TrackedService::DataSet);
        assert_eq!(record.object_reference, "$AA/LLN0$CO$audit");
    }
    assert_eq!(records[0].result, ServiceResult::Success);
    assert_eq!(records[1].result, ServiceResult::Success);
    assert_eq!(
        records[2].result,
        ServiceResult::Failure {
            error_class: 7,
            error_code: 3
        }
    );
}

#[test]
fn named_list_deletion_audits_only_committed_owner_keys() {
    use openiec61850_mms::variable_access::{
        DeleteNamedVariableListRequest, decode_delete_named_variable_list_response,
        encode_delete_named_variable_list_request,
    };
    let mut model = model();
    let owner = AssociationId(7);
    let other = AssociationId(8);
    for (scope, reference) in [(owner, "$AA/own"), (other, "$AA/foreign")] {
        model
            .data_sets_mut()
            .define_dynamic(scope, reference.into(), Vec::new())
            .unwrap();
    }
    let mut request = Vec::new();
    encode_delete_named_variable_list_request(
        1,
        &DeleteNamedVariableListRequest {
            names: vec![
                ObjectName::AssociationSpecific(b"own"),
                ObjectName::AssociationSpecific(b"foreign"),
            ],
            ..DeleteNamedVariableListRequest::default()
        },
        &mut request,
    )
    .unwrap();
    model
        .dispatch_authorized(&request, subject(owner), &DenyAll)
        .unwrap();
    assert!(matches!(
        model.dispatch_for_connection::<DenyAll>(&request, owner, None, 0),
        Err(FixedModelError::ResourceLimit(
            "data-set delete response bytes"
        ))
    ));
    assert!(model.data_sets.resolve(owner, "$AA/own").is_some());
    for count in [1, 0] {
        let reply = model.dispatch_association(&request, owner).unwrap();
        assert_eq!(
            decode_delete_named_variable_list_response(&reply)
                .unwrap()
                .1
                .number_deleted,
            count
        );
    }
    assert!(model.data_sets.resolve(other, "$AA/foreign").is_some());
    let records = model
        .service_tracking()
        .unwrap()
        .query(0, Some(owner), 4)
        .unwrap();
    assert_eq!(records.len(), 4);
    assert_eq!(
        records[0].object_reference,
        "$MMS/DeleteNamedVariableList/specific"
    );
    assert_eq!(
        records[0].result,
        ServiceResult::Failure {
            error_class: 7,
            error_code: 3
        }
    );
    assert_eq!(
        records[1].object_reference,
        "$MMS/DeleteNamedVariableList/specific"
    );
    assert_eq!(records[1].service, TrackedService::DataSet);
    assert_eq!(
        records[1].result,
        ServiceResult::Failure {
            error_class: 3,
            error_code: 0
        }
    );
    assert_eq!(records[2].object_reference, "$AA/own");
    assert_eq!(records[2].service, TrackedService::DataSet);
    assert_eq!(records[2].result, ServiceResult::Success);
    assert_eq!(
        records[3].object_reference,
        "$MMS/DeleteNamedVariableList/specific"
    );
}

#[test]
fn denied_status_tracking_observes_the_negative_pdu_budget() {
    use openiec61850_mms::{error_pdu::decode_confirmed_error, services::encode_status_request};
    let mut model = model();
    let owner = AssociationId(7);
    let mut request = Vec::new();
    encode_status_request(128, false, &mut request);
    let reply = model
        .dispatch_for_connection(&request, owner, Some((subject(owner), &DenyAll)), 32)
        .unwrap();
    let error = decode_confirmed_error(&reply).unwrap();
    assert_eq!(error.invoke_id, 128);
    assert_eq!(
        (
            error.service_error.error_class.class,
            error.service_error.error_class.value
        ),
        (7, 3)
    );
    assert!(matches!(
        model.dispatch_for_connection(
            &request,
            owner,
            Some((subject(owner), &DenyAll)),
            reply.len() - 1
        ),
        Err(FixedModelError::ResourceLimit("negative response bytes"))
    ));
    assert_eq!(
        model
            .dispatch_authorized_with_response_limit(
                &request,
                subject(owner),
                &DenyAll,
                reply.len(),
            )
            .unwrap(),
        reply
    );
    assert!(matches!(
        model.dispatch_authorized_with_response_limit(
            &request,
            subject(owner),
            &DenyAll,
            reply.len() - 1,
        ),
        Err(FixedModelError::ResourceLimit("negative response bytes"))
    ));
    let records = model
        .service_tracking()
        .unwrap()
        .query(0, Some(owner), 4)
        .unwrap();
    assert_eq!(records.len(), 4);
    for record in records {
        assert_eq!(
            record.result,
            ServiceResult::Failure {
                error_class: 7,
                error_code: 3
            }
        );
    }
}

#[test]
fn data_set_attribute_refusal_keeps_access_reason_at_the_pdu_boundary() {
    use openiec61850_mms::{
        error_pdu::decode_confirmed_error,
        variable_access::encode_get_named_variable_list_attributes_request,
    };

    let mut model = model();
    let owner = AssociationId(7);
    let mut request = Vec::new();
    encode_get_named_variable_list_attributes_request(
        128,
        ObjectName::AssociationSpecific(b"missing"),
        &mut request,
    )
    .unwrap();
    for (authorization, code) in [(None, 2), (Some((subject(owner), &DenyAll)), 3)] {
        let budget = super::super::type_attributes::error(128, 7, code).len();
        assert!(matches!(
            model.dispatch_for_connection(&request, owner, authorization, budget - 1),
            Err(FixedModelError::ResourceLimit("negative response bytes"))
        ));
        let reply = model
            .dispatch_for_connection(&request, owner, authorization, budget)
            .unwrap();
        let error = decode_confirmed_error(&reply).unwrap();
        assert_eq!(reply.len(), budget);
        assert_eq!(error.invoke_id, 128);
        assert_eq!(error.service_error.error_class.class, 7);
        assert_eq!(error.service_error.error_class.value, code);
    }
    let records = model
        .service_tracking()
        .unwrap()
        .query(0, Some(owner), 5)
        .unwrap();
    assert_eq!(records.len(), 4);
    for (record, code) in records.iter().zip([2, 2, 3, 3]) {
        assert_eq!(
            record.result,
            ServiceResult::Failure {
                error_class: 7,
                error_code: code
            }
        );
    }
}

#[test]
fn identify_resource_refusal_fits_exact_budget_and_tracks_each_attempt() {
    use openiec61850_mms::{confirmed::encode_identify_request, error_pdu::decode_confirmed_error};

    let mut model = model();
    let owner = AssociationId(7);
    let mut request = Vec::new();
    encode_identify_request(u32::MAX, &mut request);
    let expected = super::super::type_attributes::error(u32::MAX, 3, 0);
    for maximum in [expected.len() - 1, expected.len(), usize::MAX] {
        let result = model.dispatch_for_connection::<DenyAll>(&request, owner, None, maximum);
        match maximum {
            usize::MAX => assert_eq!(result.unwrap().first(), Some(&0xa1)),
            limit if limit == expected.len() => {
                let reply = result.unwrap();
                assert_eq!(reply.len(), limit);
                let error = decode_confirmed_error(&reply).unwrap();
                assert_eq!(error.invoke_id, u32::MAX);
                assert_eq!(error.service_error.error_class.class, 3);
                assert_eq!(error.service_error.error_class.value, 0);
            }
            _ => assert!(matches!(
                result,
                Err(FixedModelError::Confirmed(
                    openiec61850_mms::confirmed::ConfirmedError::BerSlice(
                        openiec61850_ber::SliceEncodeError::BufferTooSmall { .. }
                    )
                ))
            )),
        }
    }
    let records = model
        .service_tracking()
        .unwrap()
        .query(0, Some(owner), 4)
        .unwrap();
    assert_eq!(records.len(), 3);
    assert!(
        records
            .iter()
            .all(|record| record.object_reference == "$MMS/Identify")
    );
    for record in &records[..2] {
        assert_eq!(
            record.result,
            ServiceResult::Failure {
                error_class: 3,
                error_code: 0
            }
        );
    }
    assert_eq!(records[2].result, ServiceResult::Success);
    assert!(matches!(
        model.dispatch_for_connection(
            &request,
            owner,
            Some((subject(owner), &DenyAll)),
            expected.len() - 1
        ),
        Err(FixedModelError::ResourceLimit("negative response bytes"))
    ));
    let records = model
        .service_tracking()
        .unwrap()
        .query(0, Some(owner), 4)
        .unwrap();
    assert_eq!(records.len(), 4);
    assert_eq!(
        records[3].result,
        ServiceResult::Failure {
            error_class: 7,
            error_code: 3
        }
    );
}

#[test]
fn hosted_journal_uses_negotiated_budget_for_nonempty_pages() {
    use openiec61850_mms::journal::{JournalCursor, decode_read_journal};
    let mut model = model();
    let reference = "History/LLN0$events";
    let limits = JournalLimits::default();
    model
        .add_journal(
            reference.to_owned(),
            "value".to_owned(),
            LogStore::new(LogLimits::default()).unwrap(),
            limits,
        )
        .unwrap();
    for value in [false, true] {
        model
            .append_journal(
                reference,
                441_763_201_000 + u64::from(value),
                1,
                &Data::Boolean(value),
            )
            .unwrap();
    }
    let query = JournalQuery {
        name: ObjectName::DomainSpecific {
            domain_id: b"History",
            item_id: b"LLN0$events",
        },
        start: None,
        stop: None,
        variables: &[],
        after: None,
    };
    let owner = AssociationId(7);
    let mut request = Vec::new();
    encode_read_journal(9, query, limits, &mut request).unwrap();
    let full = model.dispatch_association(&request, owner).unwrap();
    let page = model
        .dispatch_association_with_response_limit(&request, owner, full.len() - 1)
        .unwrap();
    let (_, first) = decode_read_journal(&page, limits).unwrap();
    assert_eq!(first.entries.len(), 1);
    assert!(first.more_follows);
    assert_eq!(
        model
            .dispatch_association_with_response_limit(&request, owner, page.len())
            .unwrap(),
        page
    );
    assert!(matches!(
        model.dispatch_association_with_response_limit(&request, owner, 0),
        Err(FixedModelError::ResourceLimit("negative response bytes"))
    ));
    let after: &JournalCursor = &first.entries[0].cursor;
    request.clear();
    encode_read_journal(
        9,
        JournalQuery {
            after: Some(after),
            ..query
        },
        limits,
        &mut request,
    )
    .unwrap();
    let tail = model
        .dispatch_association_with_response_limit(&request, owner, page.len())
        .unwrap();
    let (_, tail) = decode_read_journal(&tail, limits).unwrap();
    assert_eq!(tail.entries.len(), 1);
    assert_ne!(&tail.entries[0].cursor, after);
    assert!(!tail.more_follows);
}

#[test]
fn hosted_journal_reverse_entry_start_continues_exclusively() {
    use openiec61850_mms::journal::{JournalStart, JournalStop, decode_read_journal};

    let mut model = model();
    let reference = "History/LLN0$events";
    let limits = JournalLimits {
        max_entries: 2,
        ..JournalLimits::default()
    };
    model
        .add_journal(
            reference.to_owned(),
            "value".to_owned(),
            LogStore::new(LogLimits::default()).unwrap(),
            limits,
        )
        .unwrap();
    for offset in 0..5 {
        model
            .append_journal(reference, 441_763_201_000 + offset, 1, &Data::Boolean(true))
            .unwrap();
    }
    let id = 4_u64.to_be_bytes();
    let query = JournalQuery {
        name: ObjectName::DomainSpecific {
            domain_id: b"History",
            item_id: b"LLN0$events",
        },
        start: Some(JournalStart::Entry(&id)),
        stop: Some(JournalStop::Entries(-4)),
        variables: &[],
        after: None,
    };
    let owner = AssociationId(7);
    let mut request = Vec::new();
    encode_read_journal(128, query, limits, &mut request).unwrap();
    let reply = model.dispatch_association(&request, owner).unwrap();
    let (invoke, first) = decode_read_journal(&reply, limits).unwrap();
    assert_eq!(invoke, 128);
    assert!(first.more_follows);
    assert_eq!(first.entries[0].cursor.entry_id, 4_u64.to_be_bytes());
    assert_eq!(first.entries[1].cursor.entry_id, 3_u64.to_be_bytes());
    request.clear();
    encode_read_journal(
        129,
        JournalQuery {
            after: Some(&first.entries[1].cursor),
            stop: Some(JournalStop::Entries(-2)),
            ..query
        },
        limits,
        &mut request,
    )
    .unwrap();
    let reply = model.dispatch_association(&request, owner).unwrap();
    let (invoke, last) = decode_read_journal(&reply, limits).unwrap();
    assert_eq!(invoke, 129);
    assert!(!last.more_follows);
    assert_eq!(last.entries[0].cursor.entry_id, 2_u64.to_be_bytes());
    assert_eq!(last.entries[1].cursor.entry_id, 1_u64.to_be_bytes());
}

#[test]
fn malformed_read_journal_audits_service_without_recording_request_bytes() {
    use openiec61850_mms::confirmed::{ConfirmedPdu, ConfirmedService, encode_confirmed_request};

    let mut model = model();
    let owner = AssociationId(7);
    let mut request = Vec::new();
    encode_confirmed_request(
        ConfirmedPdu {
            invoke_id: 9,
            service: ConfirmedService {
                tag_number: 65,
                constructed: true,
                contents: b"invalid journal request",
            },
        },
        &mut request,
    );
    assert!(model.dispatch_association(&request, owner).is_err());
    let records = model
        .service_tracking()
        .unwrap()
        .query(0, Some(owner), 2)
        .unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].service, TrackedService::Log);
    assert_eq!(records[0].object_reference, "$MMS/ReadJournal");
    assert!(matches!(records[0].result, ServiceResult::Failure { .. }));
}

#[test]
fn journal_queries_and_lg_writes_keep_exact_identity_for_success_and_denial() {
    let mut model = model();
    model
        .add_journal(
            "History/LLN0$events".to_owned(),
            "value".to_owned(),
            LogStore::new(LogLimits::default()).unwrap(),
            JournalLimits::default(),
        )
        .unwrap();
    model
        .add_log_control(b"LD0", b"LLN0$LG$events", "", "", 0, 64)
        .unwrap();
    let owner = AssociationId(7);
    let mut query = Vec::new();
    encode_read_journal(
        9,
        JournalQuery {
            name: ObjectName::DomainSpecific {
                domain_id: b"History",
                item_id: b"LLN0$events",
            },
            start: None,
            stop: None,
            variables: &[],
            after: None,
        },
        JournalLimits::default(),
        &mut query,
    )
    .unwrap();
    model.dispatch_association(&query, owner).unwrap();
    let denied = model
        .dispatch_authorized(&query, subject(owner), &DenyAll)
        .unwrap();
    assert!(matches!(
        model.dispatch_for_connection(
            &query,
            owner,
            Some((subject(owner), &DenyAll)),
            denied.len() - 1
        ),
        Err(FixedModelError::ResourceLimit("negative response bytes"))
    ));
    let mut write = Vec::new();
    encode_write_request(
        10,
        &WriteRequest {
            variables: VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: b"LLN0$LG$events$LogEna",
            }]),
            values: vec![Data::Boolean(false)],
        },
        &mut write,
    )
    .unwrap();
    model.dispatch_association(&write, owner).unwrap();
    model
        .dispatch_authorized(&write, subject(owner), &DenyAll)
        .unwrap();
    let records = model
        .service_tracking()
        .unwrap()
        .query(0, Some(owner), 10)
        .unwrap();
    assert_eq!(records.len(), 5);
    for (index, record) in records.iter().enumerate() {
        assert_eq!(record.service, TrackedService::Log);
        assert_eq!(
            record.object_reference,
            if index < 3 {
                "History/LLN0$events"
            } else {
                "LD0/LLN0$LG$events$LogEna"
            }
        );
        assert_eq!(record.association, owner);
        if matches!(index, 0 | 3) {
            assert_eq!(record.result, ServiceResult::Success);
        } else {
            assert!(matches!(
                record.result,
                ServiceResult::Failure {
                    error_class: 7,
                    error_code: 3
                }
            ));
        }
    }
}

#[test]
fn disconnect_records_only_its_pending_upload_once_and_preserves_other_owner() {
    let mut model = model();
    let files = FileService::new(
        Box::new(MemoryFileStore::new(8, 512).unwrap()),
        FileServiceLimits {
            file_bytes: 128,
            snapshot_bytes: 256,
            ..FileServiceLimits::default()
        },
    )
    .unwrap();
    model.files = Some(files);
    for owner in [AssociationId(1), AssociationId(2)] {
        let action =
            model
                .files
                .as_mut()
                .unwrap()
                .begin_upload(
                    owner,
                    8,
                    openiec61850_mms::file_service::BorrowedFileName::from_component(b"source"),
                    openiec61850_mms::file_service::BorrowedFileName::from_component(
                        if owner.0 == 1 { b"first" } else { b"second" },
                    ),
                    true,
                    1,
                    1024,
                )
                .unwrap();
        assert!(matches!(action, UploadAction::Request(_)));
    }
    model.disconnect(AssociationId(1));
    model.disconnect(AssociationId(1));
    let files = model.files.as_ref().unwrap();
    assert_eq!(files.upload_destination(AssociationId(1)), None);
    assert_eq!(files.upload_destination(AssociationId(2)), Some("second"));
    let records = model
        .service_tracking()
        .unwrap()
        .query(0, None, 10)
        .unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].association, AssociationId(1));
    assert_eq!(records[0].object_reference, "first");
    assert_eq!(records[0].service, TrackedService::File);
    assert_eq!(
        records[0].result,
        ServiceResult::Failure {
            error_class: 10,
            error_code: 0
        }
    );
    model.disconnect(AssociationId(2));
    assert_eq!(
        model
            .service_tracking()
            .unwrap()
            .query(0, None, 10)
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn cancelled_or_expired_upload_teardown_records_one_completion() {
    let owner = AssociationId(8);
    for cancelled in [false, true] {
        let mut model = model();
        let mut files = FileService::new(
            Box::new(MemoryFileStore::new(8, 512).unwrap()),
            FileServiceLimits {
                file_bytes: 128,
                snapshot_bytes: 256,
                ..FileServiceLimits::default()
            },
        )
        .unwrap();
        assert!(matches!(
            files
                .begin_upload(
                    owner,
                    9,
                    openiec61850_mms::file_service::BorrowedFileName::from_component(b"source"),
                    openiec61850_mms::file_service::BorrowedFileName::from_component(
                        b"destination"
                    ),
                    true,
                    1,
                    1024
                )
                .unwrap(),
            UploadAction::Request(_)
        ));
        if cancelled {
            assert!(!files.cancel_upload(owner, 10));
            assert!(files.cancel_upload(owner, 9));
            assert!(!files.cancel_upload(owner, 9));
            assert_eq!(files.pending_upload_destination(owner), None);
            // The dispatcher records accepted cancellation while retaining reverse cleanup.
            model.track_file_completion(owner, "destination", None);
        }
        assert!(!files.upload_expired(owner, 30_000));
        assert!(files.upload_expired(owner, 30_001));
        model.files = Some(files);
        model.disconnect(owner);
        model.disconnect(owner);
        let records = model
            .service_tracking()
            .unwrap()
            .query(0, Some(owner), 10)
            .unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].object_reference, "destination");
        assert!(matches!(records[0].result, ServiceResult::Failure { .. }));
    }
}

#[test]
fn obtain_completion_requires_its_valid_response_and_never_calls_reject_success() {
    use openiec61850_mms::{
        error_pdu::{RejectPdu, RejectReason, encode_reject},
        file_service as wire,
    };
    let mut model = model();
    let owner = AssociationId(9);
    let mut success = Vec::new();
    wire::encode_obtain_file_response(8, &mut success);
    let mut unrelated = Vec::new();
    wire::encode_file_close_response(8, &mut unrelated);
    let mut reject = Vec::new();
    encode_reject(
        RejectPdu {
            original_invoke_id: Some(8),
            reason: RejectReason {
                pdu_type: 1,
                value: 1,
            },
        },
        &mut reject,
    )
    .unwrap();
    for (response, expected) in [
        (success.as_slice(), true),
        (unrelated.as_slice(), false),
        (reject.as_slice(), false),
        (&success[..success.len() - 1], false),
        (&[], false),
    ] {
        model.track_file_completion(owner, "destination", Some(response));
        assert_eq!(
            model.service_tracking().unwrap().latest().unwrap().result == ServiceResult::Success,
            expected
        );
    }
}
