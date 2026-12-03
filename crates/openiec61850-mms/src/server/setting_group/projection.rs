//! Immutable original assignments over runtime cardinality; the existing transaction owns admission.
use super::{
    CallerMmsSettingGroup, CallerSettingActivationError, CallerSettingAttribute,
    CallerSettingGroupError, CallerSettingGroupHandler, CallerSettingGroupSeed, SettingStateError,
};
use crate::{
    data::BorrowedDataValues,
    server::{CallerMmsModel, CallerMmsPreparedWrite, CallerMmsWriteBuffer, CallerMmsWriteLimits},
    variable_access::{
        BorrowedVariableSpecification, BorrowedVariables, GeneratedVariableSource,
        type_description::TypeLimits,
    },
};
#[derive(Debug)]
struct Projection<'a> {
    seed: CallerSettingGroupSeed<'a>,
}
/// Refusal while preparing caller-owned SGCB event engineering. No live owner is changed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerSettingEventMapError {
    /// The conservative two-pass name-comparison budget is insufficient or overflows.
    Work,
    /// The output cannot hold every matching DataSet member.
    Capacity {
        /// Required event slots, including repeated/selected occurrences of one parent.
        required: usize,
    },
}
impl core::fmt::Display for CallerSettingEventMapError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "setting event map: {self:?}")
    }
}
impl core::error::Error for CallerSettingEventMapError {}

/// Caller-owned map storage for one ordered report or log DataSet.
pub struct CallerSettingEventMapTarget<'data, 'work> {
    /// Original DataSet members, including unrelated members and selections.
    pub variables: BorrowedVariables<'data>,
    /// Event declaration flags applied to matching members.
    pub declaration: crate::caller_ied::rcb::TriggerOptions,
    /// Output storage. Only the initialized prefix changes on success.
    pub bindings: &'work mut [crate::server::CallerMmsEventBinding<'data>],
    /// Number of bindings written on success. Preserved on refusal.
    pub used: usize,
}
impl GeneratedVariableSource for Projection<'_> {
    fn get(&self, index: usize) -> BorrowedVariableSpecification<'_> {
        let count = self.seed.bindings.len();
        let name = if index < count {
            self.seed.bindings[index].committed
        } else {
            self.seed
                .attribute(if index == count {
                    CallerSettingAttribute::Active
                } else {
                    CallerSettingAttribute::LastActivation
                })
                .expect("mandatory original attribute")
        };
        BorrowedVariableSpecification {
            name,
            alternate_access: None,
        }
    }
}
impl CallerMmsSettingGroup<'_, '_, '_, '_> {
    pub(super) fn preflight_projected_activation(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        group: u16,
        utc: [u8; 8],
        types: TypeLimits,
    ) -> Result<(), CallerSettingActivationError<u16>> {
        use CallerSettingActivationError as E;
        self.check_model(model, types).map_err(E::Binding)?;
        self.core()
            .committed(group)
            .ok_or(E::Core(CallerSettingGroupError::State(
                SettingStateError::Group(group),
            )))?;
        let projection = Projection { seed: self.seed() };
        model
            .validate_process_assignment_source(
                self.activation_assignment_count(),
                |index| projection.get(index).name,
                |index| self.activation_assignment(index, group, &utc).value,
            )
            .map_err(E::Model)
    }
    /// Runtime assignment cardinality, committed SG values followed by ActSG and LActTm.
    /// It is bounded by the installed source and original model limits; no temporary arrays.
    pub fn activation_assignment_count(&self) -> usize {
        self.seed().bindings.len() + 2
    }
    /// Original activation destination at a process-source position: committed SG bindings,
    /// then ActSG and LActTm. Private SE and edit-control attributes are never destinations.
    /// Returns `None` outside the installed assignment range, without allocation or model I/O.
    /// This engineering view grants no model, DataSet or report-source authority; callers must
    /// still admit the current model and bound DataSet before publishing events.
    pub fn activation_assignment_name(
        &self,
        index: usize,
    ) -> Option<crate::variable_access::ObjectName<'_>> {
        let seed = self.seed();
        if let Some(binding) = seed.bindings.get(index) {
            Some(binding.committed)
        } else if index == seed.bindings.len() {
            seed.attribute(CallerSettingAttribute::Active)
        } else if index == seed.bindings.len() + 1 {
            seed.attribute(CallerSettingAttribute::LastActivation)
        } else {
            None
        }
    }
    /// Resolve an exact scoped destination to its activation process-source position.
    /// Use this to build event maps from actual DataSet members instead of assuming SG order.
    /// AlternateAccess remains a separate projection; this lookup never matches private SE,
    /// a textual prefix, or another scope/domain. At most the installed assignment count
    /// comparisons are made, with no temporary storage or change to lifecycle state.
    pub fn activation_assignment_index(
        &self,
        name: crate::variable_access::ObjectName<'_>,
    ) -> Option<usize> {
        (0..self.activation_assignment_count())
            .find(|&index| self.activation_assignment_name(index) == Some(name))
    }
    /// Derive one event declaration from an actual ordered DataSet member. Unrelated/private
    /// members return `None`; matching members retain their original AlternateAccess and
    /// DataSet index while the source index is resolved from this installed SGCB.
    ///
    /// Every activation assigns the complete committed parent, so its selected projections
    /// are marked updated. Declaration flags are explicit caller policy, not inferred from
    /// a name. References/reasons are left absent for the installed destination and detector
    /// to supply. At most the installed assignment count comparisons, no allocation or I/O.
    /// This builds engineering only: current model/selection/DataSet/source admission remains
    /// mandatory in the original coordinated publication transaction.
    pub fn activation_event_binding<'a>(
        &self,
        index: usize,
        variable: BorrowedVariableSpecification<'a>,
        declaration: crate::caller_ied::rcb::TriggerOptions,
    ) -> Option<crate::server::CallerMmsEventBinding<'a>> {
        let source = self.activation_assignment_index(variable.name)?;
        Some(crate::server::CallerMmsEventBinding {
            member: crate::server::CallerMmsReportMemberMapping {
                index,
                source,
                selection: variable.alternate_access,
                reference: None,
                reason: None,
            },
            declaration,
            updated: true,
        })
    }
    /// Prepare every matching member of a complete ordered DataSet into caller storage.
    /// Unrelated/private members are omitted while original indices (including gaps and
    /// repeated parents with different selections) are retained. The unused output tail
    /// is preserved. Empty input or no matches produces an empty prefix.
    ///
    /// Before any output changes, reserves `2 * variables.len() * assignment_count` name
    /// comparisons and verifies the exact required capacity. The quota counts comparisons,
    /// not compared octets or time; original model/name bounds remain the caller's responsibility.
    /// No heap, runtime-sized stack array, callback, model mutation or source proof is used.
    /// Names, selections and current destination/source provenance still require admission
    /// through the original coordinated publication before actuation.
    /// # Errors
    /// Insufficient work/capacity; every output slot is preserved on either refusal.
    pub fn activation_event_bindings_into<'a>(
        &self,
        variables: &[BorrowedVariableSpecification<'a>],
        declaration: crate::caller_ied::rcb::TriggerOptions,
        maximum_comparisons: usize,
        output: &mut [crate::server::CallerMmsEventBinding<'a>],
    ) -> Result<usize, CallerSettingEventMapError> {
        self.build_activation_event_map(
            variables.iter().copied(),
            declaration,
            maximum_comparisons,
            output,
        )
    }

    /// Build the same ordered activation map directly from borrowed variables, such as the
    /// decoded definition of a bound named DataSet, without copying member specifications.
    /// The result borrows AlternateAccess from the input and grants no publication authority.
    ///
    /// # Errors
    /// Insufficient work or capacity leaves every output slot unchanged.
    pub fn activation_event_bindings_from_variables_into<'a>(
        &self,
        variables: BorrowedVariables<'a>,
        declaration: crate::caller_ied::rcb::TriggerOptions,
        maximum_comparisons: usize,
        output: &mut [crate::server::CallerMmsEventBinding<'a>],
    ) -> Result<usize, CallerSettingEventMapError> {
        self.build_activation_event_map(variables.iter(), declaration, maximum_comparisons, output)
    }

    /// Build ordered activation maps for several destinations as one preflighted operation.
    /// The comparison quota covers two passes across all members of all targets. Outputs and
    /// used counts remain unchanged if any target is short or the aggregate quota is exceeded.
    /// Map construction does not grant ownership of a report, log or current named source.
    ///
    /// # Errors
    /// Insufficient aggregate work or capacity. Capacity reports the first short target's
    /// required slot count.
    pub fn activation_event_maps_into(
        &self,
        targets: &mut [CallerSettingEventMapTarget<'_, '_>],
        maximum_comparisons: usize,
    ) -> Result<(), CallerSettingEventMapError> {
        let members = targets
            .iter()
            .try_fold(0usize, |total, target| {
                total.checked_add(target.variables.len())
            })
            .ok_or(CallerSettingEventMapError::Work)?;
        self.check_event_map_work(members, maximum_comparisons)?;
        for target in targets.iter() {
            self.check_event_map_capacity(target.variables.iter(), target.bindings.len())?;
        }
        for target in targets {
            target.used =
                self.write_event_map(target.variables.iter(), target.declaration, target.bindings);
        }
        Ok(())
    }

    fn build_activation_event_map<'a>(
        &self,
        variables: impl ExactSizeIterator<Item = BorrowedVariableSpecification<'a>> + Clone,
        declaration: crate::caller_ied::rcb::TriggerOptions,
        maximum_comparisons: usize,
        output: &mut [crate::server::CallerMmsEventBinding<'a>],
    ) -> Result<usize, CallerSettingEventMapError> {
        self.check_event_map_work(variables.len(), maximum_comparisons)?;
        self.check_event_map_capacity(variables.clone(), output.len())?;
        Ok(self.write_event_map(variables, declaration, output))
    }

    fn check_event_map_work(
        &self,
        members: usize,
        maximum_comparisons: usize,
    ) -> Result<(), CallerSettingEventMapError> {
        let work = members
            .checked_mul(self.activation_assignment_count())
            .and_then(|n| n.checked_mul(2))
            .ok_or(CallerSettingEventMapError::Work)?;
        if work > maximum_comparisons {
            return Err(CallerSettingEventMapError::Work);
        }
        Ok(())
    }

    fn check_event_map_capacity<'a>(
        &self,
        variables: impl Iterator<Item = BorrowedVariableSpecification<'a>>,
        capacity: usize,
    ) -> Result<(), CallerSettingEventMapError> {
        let required = variables
            .filter(|v| self.activation_assignment_index(v.name).is_some())
            .count();
        if required > capacity {
            return Err(CallerSettingEventMapError::Capacity { required });
        }
        Ok(())
    }

    fn write_event_map<'a>(
        &self,
        variables: impl Iterator<Item = BorrowedVariableSpecification<'a>>,
        declaration: crate::caller_ied::rcb::TriggerOptions,
        output: &mut [crate::server::CallerMmsEventBinding<'a>],
    ) -> usize {
        let mut used = 0;
        for (index, variable) in variables.enumerate() {
            if let Some(binding) = self.activation_event_binding(index, variable, declaration) {
                output[used] = binding;
                used += 1;
            }
        }
        used
    }
    /// Activate through the original model transaction with runtime-sized caller candidates.
    /// Complete binding/schema/candidate/quota admission precedes the physical callback.
    /// No report/history is inferred. Refusal preserves model and active state; candidate bytes
    /// and encoded_values scratch may change. encoded_values must fit all committed Data
    /// encodings followed by encoded ActSG/LActTm (at most 15 extra bytes). The callback must
    /// preserve application state on refusal. No allocation or
    /// runtime-sized stack metadata is used; existing const-N APIs retain their exact contract.
    /// # Errors
    /// Original binding, group, model staging or application refusal.
    #[allow(
        clippy::too_many_arguments,
        reason = "Explicit original model, physical action and caller candidate storage"
    )]
    pub fn activate_in_model_with_candidates<H: CallerSettingGroupHandler>(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        group: u16,
        now: u64,
        utc: [u8; 8],
        types: TypeLimits,
        limits: CallerMmsWriteLimits,
        candidates: &mut [CallerMmsWriteBuffer<'_>],
        encoded_values: &mut [u8],
        handler: &mut H,
    ) -> Result<(), CallerSettingActivationError<H::Error>> {
        self.activate_projected(
            model,
            group,
            now,
            utc,
            types,
            limits,
            candidates,
            encoded_values,
            handler,
            |prepared, admit| {
                admit()?;
                prepared.commit();
                Ok(0)
            },
        )
        .map(|_| ())
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "Shared original physical activation and publication transaction"
    )]
    pub(super) fn activate_projected<H: CallerSettingGroupHandler>(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        group: u16,
        now: u64,
        utc: [u8; 8],
        types: TypeLimits,
        limits: CallerMmsWriteLimits,
        candidates: &mut [CallerMmsWriteBuffer<'_>],
        encoded_values: &mut [u8],
        handler: &mut H,
        publish: impl FnOnce(
            CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_>,
            &mut dyn FnMut() -> Result<(), CallerSettingActivationError<H::Error>>,
        ) -> Result<usize, CallerSettingActivationError<H::Error>>,
    ) -> Result<usize, CallerSettingActivationError<H::Error>> {
        use CallerSettingActivationError as E;
        self.check_model(model, types).map_err(E::Binding)?;
        let committed =
            self.core()
                .committed(group)
                .ok_or(E::Core(CallerSettingGroupError::State(
                    SettingStateError::Group(group),
                )))?;
        let count = self.activation_assignment_count();
        let projection = Projection { seed: self.seed() };
        // Original committed cells already contain complete validated Data. Copy their BER
        // once to caller scratch; no schema/view references or runtime-sized metadata escape.
        let used = crate::writer::encode_into(encoded_values, |writer| {
            for i in 0..self.seed().bindings.len() {
                writer.raw(committed.encoded(i).expect("complete original group"))?;
            }
            for i in count - 2..count {
                let value = self.activation_assignment(i, group, &utc).value;
                crate::data::encode_borrowed_data(value, limits.data, writer)?;
            }
            Ok::<(), crate::data::DataError>(())
        })
        .map_err(|error| {
            E::Model(crate::server::CallerMmsModelError::Value {
                index: 0,
                error: error.into(),
            })
        })?;
        let prepared = model
            .prepare_process_update(
                BorrowedVariables::generated(&projection, count),
                BorrowedDataValues::from_validated_wire(&encoded_values[..used], count),
                limits,
                candidates,
            )
            .map_err(E::Model)?;
        let selected = publish(prepared, &mut || {
            handler
                .activate(
                    group,
                    self.core()
                        .committed(group)
                        .expect("original group preflighted"),
                )
                .map_err(|error| E::Core(CallerSettingGroupError::Application(error)))
        })?;
        self.core_mut().publish_activation(group, now);
        self.activation = utc;
        Ok(selected)
    }
}
