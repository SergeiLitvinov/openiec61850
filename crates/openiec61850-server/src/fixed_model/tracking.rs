//! Optional bounded service completion history; no secrets or request values are retained.
use super::{
    AssociationId, AuthorizationPolicy, AuthorizationSubject, FixedMmsModel, FixedModelError,
    WriteResult, decode_confirmed_request, decode_read_request, decode_write_request,
    object_reference,
};
use crate::service_tracking::{
    ServiceResult, ServiceTracker, ServiceTrackingError, ServiceTrackingLimits, TrackedService,
};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use openiec61850_mms::variable_access::{
    BorrowedAccessResult, decode_read_response_borrowed, decode_write_response_borrowed,
};
mod file_references;
impl FixedMmsModel {
    /// Enable a fresh bounded service history. Explicit reconfiguration clears the prior history.
    /// # Errors
    /// Invalid tracking limits; the existing tracker is preserved.
    pub fn enable_service_tracking(
        &mut self,
        limits: ServiceTrackingLimits,
    ) -> Result<(), ServiceTrackingError> {
        let tracker = ServiceTracker::new(limits)?;
        self.tracking = Some(tracker);
        self.tracking_failures = 0;
        Ok(())
    }
    /// Completed service metadata, available to the trusted owning application.
    pub fn service_tracking(&self) -> Option<&ServiceTracker> {
        self.tracking.as_ref()
    }
    /// Records rejected by tracker reference/time/sequence limits. This never rolls back a service.
    pub fn service_tracking_failures(&self) -> u64 {
        self.tracking_failures
    }
    /// Dispatch an association-owned request and record its mapped completion when enabled.
    /// # Errors
    /// Malformed/unsupported requests, bounded resource failures or response encoding errors.
    pub fn dispatch_association(
        &mut self,
        request: &[u8],
        association: AssociationId,
    ) -> Result<Vec<u8>, FixedModelError> {
        self.dispatch_association_with_response_limit(request, association, usize::MAX)
    }
    /// Dispatch with an explicit complete response byte budget for discovery, journals, file services,
    /// successful data-set definition/deletion, Read encoding, Write result reservation,
    /// and negative PDUs.
    /// Other service families retain their existing encoding limits; the transport must
    /// still validate every response. No shared model configuration is changed.
    /// # Errors
    /// Normal dispatch failures, or no discovery/file reply fitting the byte budget.
    pub fn dispatch_association_with_response_limit(
        &mut self,
        request: &[u8],
        association: AssociationId,
        maximum_response_bytes: usize,
    ) -> Result<Vec<u8>, FixedModelError> {
        let references = self.file_tracking_references(request, association);
        let result = self.dispatch_association_inner(request, association, maximum_response_bytes);
        let result = super::service_errors::response(request, result);
        self.track_bounded_completion(
            request,
            association,
            result,
            references,
            maximum_response_bytes,
        )
    }
    /// Authorize and dispatch one request, retaining a bounded completion record when enabled.
    /// # Errors
    /// Authorization, request, resource or response encoding failures.
    pub fn dispatch_authorized<P: AuthorizationPolicy + ?Sized>(
        &mut self,
        request: &[u8],
        subject: AuthorizationSubject<'_>,
        policy: &P,
    ) -> Result<Vec<u8>, FixedModelError> {
        self.dispatch_authorized_with_response_limit(request, subject, policy, usize::MAX)
    }
    /// Authorized dispatch with an explicit byte budget for discovery, journals, file services,
    /// successful data-set definition/deletion, Read encoding, Write result reservation,
    /// and negative PDUs.
    /// Authorization precedes pagination and service completion tracking occurs once.
    /// Other service families retain their existing limits; validate all replies at transport.
    /// # Errors
    /// Normal dispatch failures, or no discovery/file reply fitting the byte budget.
    pub fn dispatch_authorized_with_response_limit<P: AuthorizationPolicy + ?Sized>(
        &mut self,
        request: &[u8],
        subject: AuthorizationSubject<'_>,
        policy: &P,
        maximum_response_bytes: usize,
    ) -> Result<Vec<u8>, FixedModelError> {
        let references = self.file_tracking_references(request, subject.association);
        let result =
            self.dispatch_authorized_inner(request, subject, policy, maximum_response_bytes);
        let result = super::service_errors::response(request, result);
        self.track_bounded_completion(
            request,
            subject.association,
            result,
            references,
            maximum_response_bytes,
        )
    }
    pub(crate) fn dispatch_for_connection<P: AuthorizationPolicy + ?Sized>(
        &mut self,
        request: &[u8],
        association: AssociationId,
        authorization: Option<(AuthorizationSubject<'_>, &P)>,
        maximum: usize,
    ) -> Result<Vec<u8>, FixedModelError> {
        let references = self.file_tracking_references(request, association);
        let result = match authorization {
            Some((subject, policy)) => {
                self.dispatch_authorized_inner(request, subject, policy, maximum)
            }
            None => self.dispatch_association_inner(request, association, maximum),
        };
        let result = super::service_errors::response(request, result).or_else(|error| {
            super::service_errors::response_budget_refusal(request, maximum, error)
        });
        self.track_bounded_completion(request, association, result, references, maximum)
    }
    fn track_bounded_completion(
        &mut self,
        request: &[u8],
        association: AssociationId,
        result: Result<Vec<u8>, FixedModelError>,
        references: Vec<String>,
        maximum: usize,
    ) -> Result<Vec<u8>, FixedModelError> {
        self.track_completion(request, association, &result, references);
        super::service_errors::limit_negative_response(maximum, result)
    }
    pub(crate) fn track_file_budget_refusal(
        &mut self,
        owner: AssociationId,
        id: u32,
        reference: &str,
    ) {
        let error = crate::files::failure_pdu(id, crate::files::FileFailure::Resource)
            .service_error
            .error_class;
        self.track_record(
            owner,
            TrackedService::File,
            reference,
            ServiceResult::Failure {
                error_class: error.class,
                error_code: u16::try_from(error.value).unwrap_or(u16::MAX),
            },
        );
    }

    pub(crate) fn track_file_completion(
        &mut self,
        owner: AssociationId,
        reference: &str,
        response: Option<&[u8]>,
    ) {
        let result = match response {
            None => ServiceResult::Failure {
                error_class: 10,
                error_code: 0,
            },
            Some(bytes) if bytes.first() == Some(&0xa2) => {
                openiec61850_mms::error_pdu::decode_confirmed_error(bytes)
                    .ok()
                    .map_or(
                        ServiceResult::Failure {
                            error_class: 4,
                            error_code: 0,
                        },
                        |p| ServiceResult::Failure {
                            error_class: p.service_error.error_class.class,
                            error_code: u16::try_from(p.service_error.error_class.value)
                                .unwrap_or(u16::MAX),
                        },
                    )
            }
            Some(bytes)
                if openiec61850_mms::file_service::decode_obtain_file_response(bytes).is_ok() =>
            {
                ServiceResult::Success
            }
            Some(_) => ServiceResult::Failure {
                error_class: 4,
                error_code: 0,
            },
        };
        self.track_record(owner, TrackedService::File, reference, result);
    }

    pub(super) fn track_deleted_data_sets(&mut self, owner: AssociationId, references: &[String]) {
        for reference in references {
            self.track_record(
                owner,
                TrackedService::DataSet,
                reference,
                ServiceResult::Success,
            );
        }
    }

    pub(crate) fn track_record(
        &mut self,
        owner: AssociationId,
        service: TrackedService,
        reference: &str,
        result: ServiceResult,
    ) {
        let Some(tracker) = self.tracking.as_mut() else {
            return;
        };
        let timestamp = super::usable_utc_millis(self.utc_time).unwrap_or(0);
        if tracker
            .record(timestamp, owner, service, reference, result)
            .is_err()
        {
            self.tracking_failures = self.tracking_failures.saturating_add(1);
        }
    }
    #[allow(
        clippy::too_many_lines,
        reason = "service-specific result decoding shares a single audit completion boundary"
    )]
    fn track_completion(
        &mut self,
        request: &[u8],
        owner: AssociationId,
        result: &Result<Vec<u8>, FixedModelError>,
        mut references: Vec<String>,
    ) {
        if self.tracking.is_none() {
            return;
        }
        let Ok(pdu) = decode_confirmed_request(request) else {
            return;
        };
        // Successful mutations have already recorded the exact deleted keys.
        if pdu.service.tag_number == 13
            && result.as_ref().is_ok_and(|reply| {
                openiec61850_mms::variable_access::decode_delete_named_variable_list_response(reply)
                    .is_ok_and(|(_, response)| response.number_deleted > 0)
            })
        {
            return;
        }
        let service = match pdu.service.tag_number {
            5 => TrackedService::Write,
            11..=13 => TrackedService::DataSet,
            65 => TrackedService::Log,
            46 | 72..=77 => TrackedService::File,
            _ => TrackedService::Read,
        };
        let request_failed = result
            .as_ref()
            .map_or(true, |reply| matches!(reply.first(), Some(0xa2 | 0xa4)));
        let mut classify_variables = matches!(pdu.service.tag_number, 4..=6);
        if pdu.service.tag_number == 65 {
            if let Ok((_, value)) = openiec61850_mms::journal::decode_read_journal_request_borrowed(
                request,
                openiec61850_mms::journal::JournalLimits::default(),
            ) {
                references.extend(object_reference(value.name));
            }
        } else if pdu.service.tag_number == 4 {
            if let Ok((_, value)) = decode_read_request(request) {
                if let super::VariableAccess::VariableListName(name) = &value.variables
                    && request_failed
                {
                    classify_variables = false;
                    references.extend(object_reference(*name));
                } else if let Ok(specs) = self.resolve_access(&value.variables, owner) {
                    references.extend(
                        specs
                            .iter()
                            .filter_map(|spec| self.tracked_variable_reference(spec)),
                    );
                }
            }
        } else if pdu.service.tag_number == 5
            && let Ok((_, value)) = decode_write_request(request)
        {
            if let super::VariableAccess::VariableListName(name) = &value.variables
                && request_failed
            {
                classify_variables = false;
                references.extend(object_reference(*name));
            } else if let Ok(specs) = self.resolve_access(&value.variables, owner) {
                references.extend(
                    specs
                        .iter()
                        .filter_map(|spec| self.tracked_variable_reference(spec)),
                );
            }
        }
        match pdu.service.tag_number {
            1 => {
                use openiec61850_mms::services::{ObjectScope, decode_get_name_list_request};
                if let Ok((_, query)) = decode_get_name_list_request(request) {
                    match query.object_scope {
                        ObjectScope::DomainSpecific(domain) => {
                            if let Ok(domain) = core::str::from_utf8(domain) {
                                references.push(format!("$MMS/GetNameList/domain/{domain}"));
                            }
                        }
                        ObjectScope::AssociationSpecific => {
                            references.push("$MMS/GetNameList/association".into());
                        }
                        ObjectScope::VmdSpecific => {}
                    }
                }
            }
            6 => {
                use openiec61850_mms::variable_access::type_description as codec;
                if let Ok((_, name)) = codec::decode_request(request, codec::TypeLimits::default())
                {
                    references.extend(object_reference(name));
                }
            }
            11 => {
                if let Ok((_, definition)) =
                    super::decode_define_named_variable_list_request_with_access(request)
                {
                    references.extend(object_reference(definition.name));
                }
            }
            12 => {
                if let Ok((_, name)) =
                    super::decode_get_named_variable_list_attributes_request(request)
                {
                    references.extend(object_reference(name));
                }
            }
            13 => {
                use openiec61850_mms::variable_access::DeleteScope;
                if let Ok((_, query)) = super::decode_delete_named_variable_list_request(request) {
                    let scope = match query.scope {
                        DeleteScope::Specific => "$MMS/DeleteNamedVariableList/specific".into(),
                        DeleteScope::Association => {
                            "$MMS/DeleteNamedVariableList/association".into()
                        }
                        DeleteScope::Domain => query
                            .domain
                            .and_then(|domain| core::str::from_utf8(domain).ok())
                            .map_or_else(
                                || "$MMS/DeleteNamedVariableList/domain".into(),
                                |domain| format!("$MMS/DeleteNamedVariableList/domain/{domain}"),
                            ),
                        DeleteScope::Vmd => "$MMS/DeleteNamedVariableList/vmd".into(),
                    };
                    references.push(scope);
                }
            }
            _ => {}
        }
        if references.is_empty() {
            references.push(match pdu.service.tag_number {
                0 => "$MMS/Status".into(),
                1 => "$MMS/GetNameList".into(),
                2 => "$MMS/Identify".into(),
                46 => "$MMS/ObtainFile".into(),
                65 => "$MMS/ReadJournal".into(),
                72 => "$MMS/FileOpen".into(),
                73 => "$MMS/FileRead".into(),
                74 => "$MMS/FileClose".into(),
                75 => "$MMS/FileRename".into(),
                76 => "$MMS/FileDelete".into(),
                77 => "$MMS/FileDirectory/malformed-request".into(),
                tag => format!("$MMS/service/{tag}"),
            });
        }
        let results: Vec<ServiceResult> = match result {
            // Tracking has no Reject alternative. Keep the previous generic failure
            // category for unsupported dispatch; never record a wire Reject as success.
            Ok(response) if response.first() == Some(&0xa4) => vec![ServiceResult::Failure {
                error_class: 4,
                error_code: 0,
            }],
            Ok(response) if response.first() == Some(&0xa2) => {
                openiec61850_mms::error_pdu::decode_confirmed_error(response)
                    .ok()
                    .map(|p| {
                        vec![ServiceResult::Failure {
                            error_class: p.service_error.error_class.class,
                            error_code: u16::try_from(p.service_error.error_class.value)
                                .unwrap_or(u16::MAX),
                        }]
                    })
                    .unwrap_or_default()
            }
            Ok(response) if pdu.service.tag_number == 5 => decode_write_response_borrowed(response)
                .ok()
                .map(|(_, results)| {
                    results
                        .iter()
                        .map(|v| match v {
                            WriteResult::Success => ServiceResult::Success,
                            WriteResult::Failure(code) => ServiceResult::Failure {
                                error_class: 7,
                                error_code: u16::try_from(code).unwrap_or(u16::MAX),
                            },
                        })
                        .collect()
                })
                .unwrap_or_default(),
            Ok(response) if pdu.service.tag_number == 4 => decode_read_response_borrowed(response)
                .ok()
                .map(|(_, response)| {
                    response
                        .iter()
                        .map(|v| match v {
                            BorrowedAccessResult::Success(_) => ServiceResult::Success,
                            BorrowedAccessResult::Failure(code) => ServiceResult::Failure {
                                error_class: 7,
                                error_code: u16::try_from(code).unwrap_or(u16::MAX),
                            },
                        })
                        .collect()
                })
                .unwrap_or_default(),
            Ok(_) => vec![ServiceResult::Success],
            Err(FixedModelError::AccessDenied) => vec![ServiceResult::Failure {
                error_class: 7,
                error_code: 3,
            }],
            Err(FixedModelError::File(
                openiec61850_mms::file_service::FileError::ResourceLimitExceeded {
                    resource: crate::files::RESPONSE_BYTES_RESOURCE,
                    ..
                },
            )) => vec![ServiceResult::Failure {
                error_class: 11,
                error_code: 9,
            }],
            Err(error) if super::service_errors::is_response_budget_refusal(error) => {
                vec![ServiceResult::Failure {
                    error_class: 3,
                    error_code: 0,
                }]
            }
            Err(_) => vec![ServiceResult::Failure {
                error_class: 4,
                error_code: 0,
            }],
        };
        for (index, reference) in references.iter().enumerate() {
            let mapped = if classify_variables {
                variable_service(reference).unwrap_or(service)
            } else {
                service
            };
            // Only a request-level result applies to every target. A missing
            // per-item result cannot inherit another item's success.
            let result_index = if request_failed || !matches!(pdu.service.tag_number, 4 | 5) {
                0
            } else {
                index
            };
            let result = results
                .get(result_index)
                .copied()
                .unwrap_or(ServiceResult::Failure {
                    error_class: 4,
                    error_code: 0,
                });
            self.track_record(owner, mapped, reference, result);
        }
    }

    fn tracked_variable_reference(
        &self,
        spec: &super::VariableSpecification<'_>,
    ) -> Option<String> {
        let field = spec
            .alternate_access
            .as_ref()
            .and_then(|_| self.aggregate_write_targets(spec).flatten())
            .and_then(|targets| self.selected_service_field(spec, &targets));
        object_reference(
            field.map_or(spec.name, |field| super::ObjectName::DomainSpecific {
                domain_id: &field.domain,
                item_id: &field.item,
            }),
        )
    }
}

fn variable_service(reference: &str) -> Option<TrackedService> {
    let (domain, item) = reference.split_once('/')?;
    if matches!(domain, "$VMD" | "$AA") {
        return None;
    }
    let mut parts = item.split('$').skip(1);
    match (parts.next(), parts.next()) {
        (Some("RP" | "BR"), Some(_)) => Some(TrackedService::Report),
        (Some("LG"), Some(_)) => Some(TrackedService::Log),
        (Some("CO"), Some(_)) => Some(TrackedService::Control),
        (Some("SE"), Some(_)) | (Some("SP"), Some("SGCB")) => Some(TrackedService::SettingGroup),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
