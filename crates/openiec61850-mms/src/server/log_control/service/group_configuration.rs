//! Bounded staging of all original controls and resolved selections before any group commit.
use super::{
    CallerMmsLcbAccessPolicy, CallerMmsLcbGroupService, CallerMmsLcbReadTarget,
    CallerMmsLcbService, CallerMmsLcbServiceError as Error, destinations::Configuration, writer,
};
use crate::data::{self, BorrowedData, BorrowedDataValues};
use crate::variable_access::VariableAccessError;

impl<P: CallerMmsLcbAccessPolicy>
    CallerMmsLcbGroupService<'_, '_, '_, CallerMmsLcbService<'_, '_, '_, '_, '_, '_, P>>
{
    pub(super) fn prepare_configurations(
        &mut self,
        count: usize,
        values: BorrowedDataValues<'_>,
    ) -> Result<(), Error> {
        for (index, endpoint) in self.endpoints.iter().enumerate() {
            let targets = &self.workspace.targets[..count];
            if !targets.iter().any(|target| target.endpoint == index) {
                continue;
            }
            let members = targets
                .iter()
                .zip(values.iter())
                .filter(|(target, _)| target.endpoint == index)
                .map(|(target, value)| {
                    let CallerMmsLcbReadTarget::Attribute(attribute) = target.target else {
                        return Err(Error::Access);
                    };
                    Ok((attribute, value))
                });
            let candidate = endpoint.prepare_configuration(members)?;
            if let Some(selected) = candidate.selected {
                let selected = u64::try_from(selected).map_err(|_| Error::Workspace)?;
                let buffer = self
                    .workspace
                    .values
                    .get_mut(index)
                    .ok_or(Error::Workspace)?;
                buffer.stage(|bytes| {
                    let length = writer::encode_into(bytes, |w| {
                        data::encode_borrowed_data(
                            BorrowedData::Unsigned(selected),
                            endpoint.limits.services.variables.data,
                            w,
                        )
                    })?;
                    Ok::<_, VariableAccessError>(length)
                })?;
            }
            self.workspace.candidates[index] = candidate.control;
        }
        Ok(())
    }
    pub(super) fn commit_configurations(&mut self, count: usize) {
        for (index, endpoint) in self.endpoints.iter_mut().enumerate() {
            if !self.workspace.targets[..count]
                .iter()
                .any(|target| target.endpoint == index)
            {
                continue;
            }
            let selected = endpoint.destinations.map(|_| {
                let encoded = self.workspace.values[index]
                    .prepared()
                    .expect("prepared selection");
                let BorrowedData::Unsigned(selected) = data::decode_data_borrowed_with_limits(
                    encoded,
                    endpoint.limits.services.variables.data,
                )
                .expect("validated canonical selection") else {
                    unreachable!("prepared unsigned selection")
                };
                usize::try_from(selected).expect("prepared platform index")
            });
            endpoint.commit_configuration(Configuration {
                control: self.workspace.candidates[index].clone(),
                selected,
                needs_lease: false,
            });
        }
    }
}
