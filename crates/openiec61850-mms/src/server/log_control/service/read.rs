//! Explicit whole-LCB/LG reads with the original scalar engine and leaf-complete authorization.
use super::{
    ATTRIBUTES, BorrowedAccessResult, BorrowedAccessResults, BorrowedData, BorrowedReadRequest,
    CallerMmsLcbAccessPolicy, CallerMmsLcbAttribute as A, CallerMmsLcbBinding,
    CallerMmsLcbSelectionAccess, CallerMmsLcbService, CallerMmsLcbServiceError as Error,
    GeneratedReadSource, ObjectName, Scalars, VariableAccessError, preflight, variable_access,
    writer,
};
use crate::{data::BorrowedDataValues, variable_access::BorrowedVariables};
/// One explicit original Read variable; scalar attribute names/layouts remain unchanged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerMmsLcbReadTarget {
    /// One of the original nine leaf attributes.
    Attribute(A),
    /// Complete original LCB, ordered exactly as its declared schema.
    Control,
    /// LG group containing this one original LCB; other controls are not synthesized.
    Group,
}
impl<'work, P: CallerMmsLcbAccessPolicy> CallerMmsLcbService<'_, '_, '_, '_, '_, 'work, P> {
    /// Enable full LCB/LG Read resolution using one caller slot per original request member.
    /// Existing constructors without this workspace retain scalar-only Read behavior. Structure
    /// access additionally requires explicit policy admission and permission for every leaf.
    /// No request pointers or values are retained in these slots; Write behavior is unchanged.
    #[must_use]
    pub fn with_read_targets(mut self, targets: &'work mut [CallerMmsLcbReadTarget]) -> Self {
        self.read_targets = Some(targets);
        self
    }
    pub(super) fn read_structured(
        &mut self,
        id: u32,
        request: BorrowedReadRequest<'_>,
        list: Option<crate::server::CallerNamedList<'_>>,
        output: &mut [u8],
    ) -> Result<usize, Error> {
        let vars = super::named::variables(request.variables, list)?;
        let count = vars.len();
        if count == 0 || count > self.limits.services.variables.max_items {
            return Err(Error::Access);
        }
        let targets = self.read_targets.as_deref_mut().ok_or(Error::Workspace)?;
        if targets.len() < count {
            return Err(Error::Workspace);
        }
        for (target, variable) in targets.iter_mut().zip(vars.iter()) {
            if variable.alternate_access.is_some() && !self.component_access {
                return Err(Error::Access);
            }
            *target = self.binding.selected_target(
                variable.name,
                variable.alternate_access,
                self.limits.services.variables,
            )?;
        }
        preflight(output.len().min(self.limits.max_pdu_size), |w| {
            self.render_read(id, request, count, w)
        })?;
        self.authorize_read(count, vars, list)?;
        writer::encode_into(output, |w| self.render_read(id, request, count, w)).map_err(Into::into)
    }
    fn authorize_read(
        &mut self,
        count: usize,
        vars: BorrowedVariables<'_>,
        list: Option<crate::server::CallerNamedList<'_>>,
    ) -> Result<(), Error> {
        self.authorize_operation(false, count, list)?;
        for ((index, target), variable) in self.read_targets.as_deref().ok_or(Error::Workspace)?
            [..count]
            .iter()
            .enumerate()
            .zip(vars.iter())
        {
            if let Some(selection) = variable.alternate_access
                && !self
                    .policy
                    .authorize_selection(CallerMmsLcbSelectionAccess {
                        context: self.context,
                        index,
                        name: variable.name,
                        source: self.binding.read_target(
                            variable.name,
                            self.limits.services.variables.max_identifier_length,
                        )?,
                        selected: *target,
                        selection,
                        write: false,
                    })
            {
                return Err(Error::Denied(Some(index)));
            }
            if let CallerMmsLcbReadTarget::Attribute(attribute) = *target {
                if !self
                    .policy
                    .authorize_attribute(self.context, index, attribute, None)
                {
                    return Err(Error::Denied(Some(index)));
                }
            } else {
                if !self
                    .policy
                    .authorize_read_structure(self.context, index, *target)
                {
                    return Err(Error::Denied(Some(index)));
                }
                for attribute in ATTRIBUTES {
                    if !self
                        .policy
                        .authorize_attribute(self.context, index, attribute, None)
                    {
                        return Err(Error::Denied(Some(index)));
                    }
                }
            }
        }
        Ok(())
    }
    fn render_read(
        &self,
        id: u32,
        request: BorrowedReadRequest<'_>,
        count: usize,
        w: &mut writer::Writer<'_>,
    ) -> Result<(), VariableAccessError> {
        let scalars = Scalars {
            control: self.control,
            journal: &self.journal,
            binding: self.binding,
            trigger: &self.trigger,
            includes_date: self.metadata.is_none_or(|p| p.includes_date),
            attributes: &ATTRIBUTES,
        };
        let leaves: [_; 9] = core::array::from_fn(|i| scalars.value(ATTRIBUTES[i]));
        let control = BorrowedData::Structure(BorrowedDataValues::from_slice(&leaves));
        let controls = [control];
        let group = BorrowedData::Structure(BorrowedDataValues::from_slice(&controls));
        let targets = self
            .read_targets
            .as_deref()
            .ok_or(VariableAccessError::MissingField("LCB Read workspace"))?;
        let source = ReadSource {
            scalars: &scalars,
            control,
            group,
            targets: &targets[..count],
        };
        variable_access::borrowed::encode_read_response_with::<VariableAccessError>(
            id,
            request
                .specification_with_result
                .then_some(request.variables),
            count,
            self.limits.services.variables,
            |w| {
                variable_access::borrowed::encode_access_results(
                    BorrowedAccessResults::generated(&source, count),
                    self.limits.services.variables,
                    w,
                )
            },
            w,
        )
    }
}
#[derive(Debug)]
struct ReadSource<'a, 'n, 's, 'm, 'b> {
    scalars: &'a Scalars<'a, 'n, 's, 'm, 'b>,
    control: BorrowedData<'a>,
    group: BorrowedData<'a>,
    targets: &'a [CallerMmsLcbReadTarget],
}
impl GeneratedReadSource for ReadSource<'_, '_, '_, '_, '_> {
    fn get(&self, index: usize) -> BorrowedAccessResult<'_> {
        BorrowedAccessResult::Success(match self.targets[index] {
            CallerMmsLcbReadTarget::Attribute(attribute) => self.scalars.value(attribute),
            CallerMmsLcbReadTarget::Control => self.control,
            CallerMmsLcbReadTarget::Group => self.group,
        })
    }
}
impl CallerMmsLcbBinding<'_> {
    pub(super) fn read_target(
        &self,
        name: ObjectName<'_>,
        maximum: usize,
    ) -> Result<CallerMmsLcbReadTarget, Error> {
        let ObjectName::DomainSpecific { domain_id, item_id } = name else {
            return Err(Error::Access);
        };
        if domain_id != self.domain.as_bytes()
            || domain_id.len() > maximum
            || item_id.len() > maximum
        {
            return Err(Error::Access);
        }
        let mut parts = item_id.split(|b| *b == b'$');
        if parts.next() != Some(self.logical_node.as_bytes()) || parts.next() != Some(b"LG") {
            return Err(Error::Access);
        }
        let Some(control) = parts.next() else {
            return Ok(CallerMmsLcbReadTarget::Group);
        };
        if control != self.name.as_bytes() {
            return Err(Error::Access);
        }
        let Some(leaf) = parts.next() else {
            return Ok(CallerMmsLcbReadTarget::Control);
        };
        if parts.next().is_some() {
            return Err(Error::Access);
        }
        ATTRIBUTES
            .into_iter()
            .find(|a| a.name().as_bytes() == leaf)
            .map(CallerMmsLcbReadTarget::Attribute)
            .ok_or(Error::Access)
    }
}
