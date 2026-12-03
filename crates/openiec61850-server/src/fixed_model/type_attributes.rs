//! Explicit model metadata and authorization for GetVariableAccessAttributes.
use super::{
    AuthorizationPolicy, AuthorizationSubject, AuthorizedService, ComponentSchema, Data,
    FixedMmsModel, FixedModelError, ObjectName, decode_data, is_authorized_name,
    validate_component_schema,
};
#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;
use openiec61850_mms::error_pdu::{
    ConfirmedErrorPdu, ErrorClass, ServiceError, encode_confirmed_error,
};
use openiec61850_mms::variable_access::type_description::{
    self as codec, TypeDescription as Type, TypeLimits, VariableAttributes,
};
impl FixedMmsModel {
    /// Declare a variable's stable type before serving it. Existing values must conform.
    /// All supported subsequent writes, including selections, enforce this declaration.
    /// Component names also configure named AlternateAccess; unnamed structures have
    /// no component-name lookup. Unconfigured variables refuse metadata queries.
    ///
    /// # Errors
    /// Rejects absent variables, invalid/over-limit schemas or incompatible current values.
    /// Model metadata and values are preserved on failure.
    pub fn set_variable_type(
        &mut self,
        name: ObjectName<'_>,
        description: Type,
    ) -> Result<(), FixedModelError> {
        let index = self
            .position(name)
            .ok_or(FixedModelError::InvalidIdentifier)?;
        if self.variable_types[index]
            .as_ref()
            .is_some_and(|kind| kind != &description)
            && (!super::reconfiguration::ordinary(&self.variables[index].item)
                || self.declaration_bound(index))
        {
            return Err(FixedModelError::InvalidComponentSchema);
        }
        let mut encoded = Vec::new();
        let type_limits = TypeLimits {
            max_identifier_length: self
                .max_type_identifier_length
                .min(TypeLimits::default().max_identifier_length),
            ..TypeLimits::default()
        };
        codec::encode_type(&description, type_limits, &mut encoded)
            .map_err(FixedModelError::VariableAccess)?;
        let value =
            decode_data(&self.variables[index].encoded_value).map_err(FixedModelError::Data)?;
        if !conforms(&description, &value) {
            return Err(FixedModelError::InvalidComponentSchema);
        }
        let components = schema(&description);
        if !validate_component_schema(&value, &components, type_limits.max_identifier_length)? {
            return Err(FixedModelError::InvalidComponentSchema);
        }
        self.component_schemas[index] = components;
        if self.variable_types[index].as_ref() != Some(&description) {
            self.enum_rules[index] = None;
        }
        self.variable_types[index] = Some(description);
        Ok(())
    }

    pub(super) fn variable_attributes<P: AuthorizationPolicy + ?Sized>(
        &self,
        request: &[u8],
        authorization: Option<(AuthorizationSubject<'_>, &P)>,
        maximum_response_bytes: usize,
    ) -> Result<Vec<u8>, FixedModelError> {
        let (id, name) = codec::decode_request(request, TypeLimits::default())
            .map_err(FixedModelError::VariableAccess)?;
        let negative = |class, value| Ok(error(id, class, value));
        let defaults = TypeLimits::default();
        let response_limits = TypeLimits {
            max_pdu_size: defaults.max_pdu_size.min(maximum_response_bytes),
            ..defaults
        };
        // Check permission before existence or metadata lookup to avoid disclosing objects.
        if authorization.is_some_and(|(subject, policy)| {
            !is_authorized_name(policy, subject, AuthorizedService::Read, name)
        }) {
            return negative(7, 3); // access / object-access-denied
        }
        if authorization.is_some_and(|(subject, policy)| {
            !self.sources_read_permitted(
                &super::VariableSpecification {
                    name,
                    alternate_access: None,
                },
                subject,
                policy,
            )
        }) {
            return negative(7, 3);
        }
        if let Some(description) = self.report_type(name).or_else(|| self.aggregate_type(name)) {
            let mut output = Vec::new();
            codec::encode_response(
                id,
                &VariableAttributes {
                    deletable: false,
                    description,
                },
                response_limits,
                &mut output,
            )
            .map_err(FixedModelError::VariableAccess)?;
            return Ok(output);
        }
        let Some(index) = self.position(name) else {
            return negative(7, 2); // access / object-non-existent
        };
        let Some(description) = &self.variable_types[index] else {
            return negative(4, 0); // service / other; type not configured
        };
        let mut output = Vec::new();
        codec::encode_response(
            id,
            &VariableAttributes {
                deletable: false,
                description: description.clone(),
            },
            response_limits,
            &mut output,
        )
        .map_err(FixedModelError::VariableAccess)?;
        Ok(output)
    }
}
pub(super) fn error(id: u32, class: u8, value: i64) -> Vec<u8> {
    let mut result = Vec::new();
    encode_confirmed_error(
        ConfirmedErrorPdu {
            invoke_id: id,
            modifier_position: None,
            service_error: ServiceError {
                error_class: ErrorClass { class, value },
                additional_code: None,
                additional_description: None,
                service_specific_information: None,
            },
        },
        &mut result,
    )
    .expect("fixed legal error class and empty optional fields");
    result
}
pub(super) fn schema(value: &Type) -> Vec<ComponentSchema> {
    match value {
        Type::Array { element, .. } => schema(element),
        Type::Structure(components) if components.iter().all(|item| item.name.is_some()) => {
            components
                .iter()
                .map(|item| ComponentSchema {
                    name: item.name.clone().expect("all names checked"),
                    children: schema(&item.description),
                })
                .collect()
        }
        _ => Vec::new(),
    }
}
pub(super) fn conforms(kind: &Type, value: &Data<'_>) -> bool {
    kind.accepts_value(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixed_model::{FixedModelLimits, FixedVariable, encode_data};
    use crate::report_control::AssociationId;
    use openiec61850_mms::error_pdu::decode_confirmed_error;
    use openiec61850_mms::variable_access::type_description::TypeComponent;
    use openiec61850_mms::variable_access::{
        AlternateAccess, VariableAccess, VariableSpecification, WriteRequest, WriteResult,
        decode_write_response, encode_write_request,
    };
    fn name() -> ObjectName<'static> {
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LN$ST$value",
        }
    }
    fn model(value: &Data<'_>) -> FixedMmsModel {
        let mut bytes = Vec::new();
        encode_data(value, &mut bytes).unwrap();
        FixedMmsModel::new_variables(
            b"vendor",
            b"model",
            b"1",
            vec![FixedVariable {
                domain: b"LD".to_vec(),
                item: b"LN$ST$value".to_vec(),
                encoded_value: bytes,
            }],
            FixedModelLimits::default(),
        )
        .unwrap()
    }
    fn query(model: &mut FixedMmsModel, name: ObjectName<'_>) -> Vec<u8> {
        let mut request = Vec::new();
        codec::encode_request(9, name, TypeLimits::default(), &mut request).unwrap();
        model
            .dispatch_association(&request, AssociationId(1))
            .unwrap()
    }
    #[test]
    fn metadata_is_explicit_stable_and_denied_before_existence_lookup() {
        let mut model = model(&Data::Integer(0));
        let unconfigured = query(&mut model, name());
        assert_eq!(
            decode_confirmed_error(&unconfigured)
                .unwrap()
                .service_error
                .error_class,
            ErrorClass { class: 4, value: 0 }
        );
        model.set_variable_type(name(), Type::Integer(8)).unwrap();
        let attributes = query(&mut model, name());
        let mut request = Vec::new();
        codec::encode_request(9, name(), TypeLimits::default(), &mut request).unwrap();
        assert_eq!(
            model
                .dispatch_association_with_response_limit(
                    &request,
                    AssociationId(1),
                    attributes.len()
                )
                .unwrap(),
            attributes
        );
        assert!(matches!(
            model.dispatch_association_with_response_limit(
                &request,
                AssociationId(1),
                attributes.len() - 1
            ),
            Err(FixedModelError::VariableAccess(
                openiec61850_mms::variable_access::VariableAccessError::ResourceLimitExceeded {
                    resource: "type bytes",
                    ..
                }
            ))
        ));
        assert_eq!(
            codec::decode_response(&attributes, TypeLimits::default())
                .unwrap()
                .1
                .description,
            Type::Integer(8)
        );
        assert!(model.set_variable_type(name(), Type::Boolean).is_err());
        assert_eq!(query(&mut model, name()), attributes);
        let missing = ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"absent",
        };
        assert_eq!(
            decode_confirmed_error(&query(&mut model, missing))
                .unwrap()
                .service_error
                .error_class,
            ErrorClass { class: 7, value: 2 }
        );
        for name in [name(), missing] {
            let mut request = Vec::new();
            codec::encode_request(9, name, TypeLimits::default(), &mut request).unwrap();
            let response = model
                .dispatch_authorized(
                    &request,
                    AuthorizationSubject {
                        association: AssociationId(1),
                        principal: None,
                        evidence: crate::authorization::AuthenticationEvidence::default(),
                    },
                    &crate::authorization::DenyAll,
                )
                .unwrap();
            assert_eq!(
                decode_confirmed_error(&response)
                    .unwrap()
                    .service_error
                    .error_class,
                ErrorClass { class: 7, value: 3 }
            );
            assert!(matches!(
                model.dispatch_authorized_with_response_limit(
                    &request,
                    AuthorizationSubject {
                        association: AssociationId(1),
                        principal: None,
                        evidence: crate::authorization::AuthenticationEvidence::default(),
                    },
                    &crate::authorization::DenyAll,
                    response.len() - 1,
                ),
                Err(FixedModelError::ResourceLimit("negative response bytes"))
            ));
        }
    }
    #[test]
    fn selected_writes_enforce_declared_width_and_preserve_metadata() {
        assert!(conforms(&Type::VisibleString(0), &Data::VisibleString(b"")));
        assert!(!conforms(
            &Type::VisibleString(0),
            &Data::VisibleString(b"x")
        ));
        assert!(conforms(
            &Type::VisibleString(-2),
            &Data::VisibleString(b"x")
        ));
        assert!(!conforms(
            &Type::VisibleString(2),
            &Data::VisibleString(b"x")
        ));
        let mut model = model(&Data::Structure(vec![Data::Integer(0)]));
        model.max_type_identifier_length = 3;
        assert!(
            model
                .set_variable_type(
                    name(),
                    Type::Structure(vec![TypeComponent {
                        name: Some(b"number".to_vec()),
                        description: Type::Integer(8),
                    }])
                )
                .is_err()
        );
        model.max_type_identifier_length = 256;
        model
            .set_variable_type(
                name(),
                Type::Structure(vec![TypeComponent {
                    name: Some(b"number".to_vec()),
                    description: Type::Integer(8),
                }]),
            )
            .unwrap();
        let original_type = query(&mut model, name());
        for (value, expected) in [
            (127, WriteResult::Success),
            (128, WriteResult::Failure(7)),
            (-128, WriteResult::Success),
            (-129, WriteResult::Failure(7)),
        ] {
            let mut request = Vec::new();
            encode_write_request(
                1,
                &WriteRequest {
                    variables: VariableAccess::ListOfVariableSpecifications(vec![
                        VariableSpecification {
                            name: name(),
                            alternate_access: Some(AlternateAccess::Component(b"number")),
                        },
                    ]),
                    values: vec![Data::Integer(value)],
                },
                &mut request,
            )
            .unwrap();
            let response = model
                .dispatch_association(&request, AssociationId(1))
                .unwrap();
            assert_eq!(decode_write_response(&response).unwrap().1, [expected]);
            assert_eq!(query(&mut model, name()), original_type);
        }
        assert_eq!(
            decode_data(&model.variables[0].encoded_value).unwrap(),
            Data::Structure(vec![Data::Integer(-128)])
        );
    }
}
