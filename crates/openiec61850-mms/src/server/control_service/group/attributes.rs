//! Protected CO container schema assembled from original registered control attributes.
use super::{CallerMmsControlGroup, CallerMmsModel, ControlServiceError, ObjectName};
use crate::{
    server::{
        CallerMmsModelDirectoryPolicy, CallerMmsVariableAttributesAccess,
        CallerMmsVariableAttributesLimits, CallerMmsVariableAttributesRequest,
    },
    variable_access::type_description::{
        self, BorrowedType, BorrowedTypeComponent, BorrowedTypeComponents, BorrowedTypeDescription,
        BorrowedVariableAttributes,
    },
    writer,
};
/// Preflighted virtual container disclosure, tied to exact original registered source rows.
#[derive(Clone, Copy, Debug)]
pub struct ControlGroupAttributesAccess<'a> {
    /// Exact requested parent and trusted association identity.
    pub request: CallerMmsVariableAttributesRequest<'a>,
    /// Original Oper defining this control object.
    pub oper: ObjectName<'a>,
    /// Transient aggregate schema; no value row or inferred type is retained.
    pub attributes: BorrowedVariableAttributes<'a>,
    /// Original model indices in registration order, one per immediate CO attribute.
    pub sources: &'a [usize],
    /// Complete response bytes, including the confirmed envelope.
    pub encoded_size: usize,
}
/// Separate container-disclosure permission; original leaf schema permissions remain required.
pub trait ControlGroupAttributesPolicy: CallerMmsModelDirectoryPolicy {
    /// Deny by default, after complete container/type/response preflight and before leaf checks.
    fn authorize_control_attributes(&mut self, _request: ControlGroupAttributesAccess<'_>) -> bool {
        false
    }
}
impl CallerMmsControlGroup<'_, '_, '_> {
    /// Serve the CO object type required by control-client discovery from original field rows.
    /// Only immediate Oper/SBO/SBOw/Cancel schemas are aggregated. Unknown siblings/nested aliases
    /// are refused; no missing schema is inferred from a current value. An explicitly registered
    /// parent or unrelated request returns None for the original protected metadata handler.
    /// No parent value/cache/model row is created. Parent and every original leaf permission
    /// must allow disclosure, after complete sizing; failures preserve output and model.
    /// # Errors
    /// Original binding, unsupported subtree, missing schema, type/output quotas or permission.
    #[allow(
        clippy::too_many_lines,
        reason = "Keep complete subtree sizing and parent/leaf authorization before one output commit"
    )]
    pub fn encode_control_attributes(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        request: CallerMmsVariableAttributesRequest<'_>,
        limits: CallerMmsVariableAttributesLimits,
        policy: &mut impl ControlGroupAttributesPolicy,
        output: &mut [u8],
    ) -> Result<Option<usize>, ControlServiceError> {
        if model.get(request.name).is_some() {
            return Ok(None);
        }
        let ObjectName::DomainSpecific { domain_id, item_id } = request.name else {
            return Ok(None);
        };
        let control = self.controls.iter().find(|control| {
            let ObjectName::DomainSpecific {
                domain_id: control_domain,
                item_id: control_item,
            } = control.binding.oper
            else {
                return false;
            };
            control_domain == domain_id && control_item.strip_suffix(b"$Oper") == Some(item_id)
        });
        let Some(control) = control else {
            return Ok(None);
        };
        self.validate(model)?;
        writer::measured(|w| {
            type_description::encode_name_request(request.invoke_id, request.name, limits.types, w)
        })?;
        let placeholder = BorrowedTypeDescription::Boolean;
        let mut components = [BorrowedTypeComponent {
            name: None,
            description: BorrowedType::from_node(&placeholder),
        }; 4];
        let mut sources = [0; 4];
        let mut child_sizes = [0; 4];
        let mut count = 0;
        for index in 0..model.len() {
            let Some(ObjectName::DomainSpecific {
                domain_id: d,
                item_id: i,
            }) = model.name_at(index)
            else {
                continue;
            };
            if d != domain_id {
                continue;
            }
            let Some(suffix) = i
                .strip_prefix(item_id)
                .and_then(|tail| tail.strip_prefix(b"$"))
            else {
                continue;
            };
            if ![&b"Oper"[..], b"SBO", b"SBOw", b"Cancel"].contains(&suffix) {
                return Err(ControlServiceError::RequestProfile);
            }
            let name = model.name_at(index).ok_or(ControlServiceError::Schema)?;
            let description = model
                .get(name)
                .and_then(crate::server::CallerMmsValue::schema)
                .ok_or(ControlServiceError::Schema)?;
            let attributes = BorrowedVariableAttributes {
                deletable: false,
                description,
            };
            child_sizes[count] = type_description::PreparedAttributes::new(
                request.invoke_id,
                attributes,
                limits.types,
            )?
            .size();
            components[count] = BorrowedTypeComponent {
                name: Some(suffix),
                description,
            };
            sources[count] = index;
            count += 1;
        }
        let node = BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(
            &components[..count],
        ));
        let attributes = BorrowedVariableAttributes {
            deletable: false,
            description: BorrowedType::from_node(&node),
        };
        let prepared =
            type_description::PreparedAttributes::new(request.invoke_id, attributes, limits.types)?;
        let required = prepared.size();
        super::super::wire::fit(required, limits.max_response_bytes.min(output.len()))?;
        if !policy.authorize_control_attributes(ControlGroupAttributesAccess {
            request,
            oper: control.binding.oper,
            attributes,
            sources: &sources[..count],
            encoded_size: required,
        }) {
            return Err(ControlServiceError::AccessDenied);
        }
        for offset in 0..count {
            let model_index = sources[offset];
            let name = model
                .name_at(model_index)
                .ok_or(ControlServiceError::Schema)?;
            if !policy.authorize_variable_attributes(CallerMmsVariableAttributesAccess {
                request: CallerMmsVariableAttributesRequest { name, ..request },
                model_index,
                attributes: BorrowedVariableAttributes {
                    deletable: false,
                    description: components[offset].description,
                },
                encoded_size: child_sizes[offset],
            }) {
                return Err(ControlServiceError::AccessDenied);
            }
        }
        Ok(Some(prepared.encode_into(output)?))
    }
}
