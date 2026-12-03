//! Group type composition through the original type codec, bounded caller scratch and policies.
use super::{
    ATTRIBUTES, CallerMmsLcbAccessPolicy, CallerMmsLcbGroupService, CallerMmsLcbReadTarget,
    CallerMmsLcbService, CallerMmsLcbServiceError as Error, ObjectName, preflight, writer,
};
use crate::{
    server::CallerMmsWriteBuffer,
    variable_access::{
        BorrowedVariables,
        type_description::{
            self, BorrowedType, BorrowedTypeComponent, BorrowedTypeComponents,
            BorrowedTypeDescription as T, BorrowedVariableAttributes, GeneratedTypeComponents,
            TypeLimits,
        },
    },
};
impl<P: CallerMmsLcbAccessPolicy>
    CallerMmsLcbGroupService<'_, '_, '_, CallerMmsLcbService<'_, '_, '_, '_, '_, '_, P>>
{
    /// Validate LG-only membership across original endpoints before protected registry Define.
    /// # Errors
    /// Invalid/duplicate/context-mismatched endpoint, unsupported/foreign member or quotas.
    pub fn validate_list_members(&mut self, variables: BorrowedVariables<'_>) -> Result<(), Error> {
        let limits = self.validate()?;
        if variables.is_empty() || variables.len() > limits.services.variables.max_items {
            return Err(Error::Access);
        }
        self.resolve(variables)
    }
    /// Generate group/LCB/leaf names, including duplicate LG roots for the existing merge engine.
    /// Name position / 11 is the original endpoint index, even for hidden/duplicate contributions.
    /// Names borrow engineering and caller buffers; this method does not grant wire disclosure.
    /// # Errors
    /// Invalid endpoint group or short caller name/buffer arrays. No output changes on refusal.
    pub fn directory_names_into<'a>(
        &'a self,
        buffers: &'a mut [[[u8; 64]; 11]],
        names: &mut [ObjectName<'a>],
    ) -> Result<usize, Error> {
        self.validate()?;
        let count = self
            .endpoints
            .len()
            .checked_mul(11)
            .ok_or(Error::Workspace)?;
        if buffers.len() < self.endpoints.len() || names.len() < count {
            return Err(Error::Workspace);
        }
        for ((endpoint, bytes), names) in self
            .endpoints
            .iter()
            .zip(buffers)
            .zip(names.as_chunks_mut::<11>().0)
        {
            names.copy_from_slice(&endpoint.binding.metadata_names_into(bytes)?);
        }
        Ok(count)
    }
    pub(super) fn metadata_response(
        &mut self,
        id: u32,
        name: ObjectName<'_>,
        request_types: TypeLimits,
        output: &mut [u8],
    ) -> Result<usize, Error> {
        let mut limits = self.validate()?;
        limits.services.types = limits.services.types.intersect(request_types);
        let mut found = None;
        for (index, endpoint) in self.endpoints.iter().enumerate() {
            if let Ok(target) = endpoint
                .binding
                .read_target(name, limits.services.variables.max_identifier_length)
            {
                found = Some((index, target));
                break;
            }
        }
        let (index, target) = found.ok_or(Error::Access)?;
        if target != CallerMmsLcbReadTarget::Group {
            return self.endpoints[index].metadata_response(id, name, request_types, output);
        }
        if self.workspace.values.len() < self.endpoints.len() {
            return Err(Error::Workspace);
        }
        let binding = self.endpoints[index].binding;
        let mut count = 0;
        for (endpoint, value) in self.endpoints.iter().zip(self.workspace.values.iter_mut()) {
            if endpoint.binding.domain != binding.domain
                || endpoint.binding.logical_node != binding.logical_node
            {
                continue;
            }
            let profile = endpoint.metadata.ok_or(Error::Binding)?;
            let types = profile.types()?;
            let components = core::array::from_fn::<_, 9, _>(|i| BorrowedTypeComponent {
                name: Some(ATTRIBUTES[i].name().as_bytes()),
                description: BorrowedType::from_node(&types[i]),
            });
            let lcb = T::Structure(BorrowedTypeComponents::from_slice(&components));
            value.stage(|bytes| {
                type_description::encode_type_into(
                    BorrowedType::from_node(&lcb),
                    limits.services.types,
                    bytes,
                )
            })?;
            count += 1;
        }
        let source = Components {
            endpoints: self.endpoints,
            values: self.workspace.values,
            index,
            limits: limits.services.types,
        };
        let node = T::Structure(BorrowedTypeComponents::generated(&source, count));
        let attributes = BorrowedVariableAttributes {
            deletable: false,
            description: BorrowedType::from_node(&node),
        };
        let encode = |w: &mut writer::Writer<'_>| {
            type_description::encode_attributes(id, attributes, limits.services.types, w)
        };
        preflight(output.len().min(limits.max_pdu_size), encode)?;
        for endpoint in self.endpoints.iter_mut() {
            if endpoint.binding.domain == binding.domain
                && endpoint.binding.logical_node == binding.logical_node
                && !endpoint.policy.authorize_metadata(endpoint.context, name)
            {
                return Err(Error::Denied(None));
            }
        }
        // Reborrow original immutable owners after all disclosure callbacks.
        let source = Components {
            endpoints: self.endpoints,
            values: self.workspace.values,
            index,
            limits: limits.services.types,
        };
        let node = T::Structure(BorrowedTypeComponents::generated(&source, count));
        let attributes = BorrowedVariableAttributes {
            deletable: false,
            description: BorrowedType::from_node(&node),
        };
        writer::encode_into(output, |w| {
            type_description::encode_attributes(id, attributes, limits.services.types, w)
        })
        .map_err(Into::into)
    }
}
struct Components<'a, 'n, 's, 'm, 'b, 'w, 'v, P> {
    endpoints: &'a [CallerMmsLcbService<'a, 'n, 's, 'm, 'b, 'w, P>],
    values: &'a [CallerMmsWriteBuffer<'v>],
    index: usize,
    limits: TypeLimits,
}
impl<P> core::fmt::Debug for Components<'_, '_, '_, '_, '_, '_, '_, P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LCB schema components")
            .field("endpoints", &self.endpoints.len())
            .finish()
    }
}
impl<P> GeneratedTypeComponents for Components<'_, '_, '_, '_, '_, '_, '_, P> {
    fn get(&self, position: usize) -> BorrowedTypeComponent<'_> {
        let binding = self.endpoints[self.index].binding;
        let (index, endpoint) = self
            .endpoints
            .iter()
            .enumerate()
            .filter(|(_, endpoint)| {
                endpoint.binding.domain == binding.domain
                    && endpoint.binding.logical_node == binding.logical_node
            })
            .nth(position)
            .expect("bounded original schema child");
        BorrowedTypeComponent {
            name: Some(endpoint.binding.name.as_bytes()),
            description: type_description::decode_type_borrowed(
                self.values[index].prepared().expect("staged LCB schema"),
                self.limits,
            )
            .expect("validated original LCB schema"),
        }
    }
}
