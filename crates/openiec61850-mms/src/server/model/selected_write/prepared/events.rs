//! Bounded event selection over exclusively staged old/final parent projections.
use super::{CallerMmsPreparedWrite, CallerMmsReportMemberMapping};
use crate::{
    caller_ied::rcb::TriggerOptions,
    server::{CallerMmsModelError, CallerMmsReadLimits},
};

/// Explicit declaration and update footprint for one ordered data-set projection.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsEventBinding<'a> {
    /// Original Write source, selected data-set index/reference and projection.
    /// Its reason is replaced by the detected reason; no supplied reason is trusted.
    pub member: CallerMmsReportMemberMapping<'a>,
    /// Declaration flags, separately intersected with enabled RCB/LCB triggers.
    pub declaration: TriggerOptions,
    /// Whether this projection was explicitly updated, including an equal-value update.
    /// The caller supplies the footprint; a sibling-only Write must set this false.
    pub updated: bool,
}
/// One explicit sampling cause; no timer, GI request or RCB state is inferred.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerMmsEventTrigger {
    /// Compare original/final encoded projections and apply declaration/update flags.
    Changes,
    /// Snapshot every bound member if integrity is enabled.
    Integrity,
    /// Snapshot every bound member if GI is enabled.
    GeneralInterrogation,
}
/// Temporary output/scratch; neither model nor report storage is part of this workspace.
pub struct CallerMmsEventWorkspace<'work, 'binding> {
    /// Capacity for every binding; success returns the populated prefix length.
    pub members: &'work mut [CallerMmsReportMemberMapping<'binding>],
    /// Reused standalone original projection buffer.
    pub previous: &'work mut [u8],
    /// Reused standalone final projection buffer.
    pub candidate: &'work mut [u8],
}
/// Event selection failed without retained model/history/queue changes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsEventError {
    /// Output mapping capacity must cover the entire binding set, even if no trigger fires.
    Workspace {
        /// Required mapping slots.
        required: usize,
    },
    /// Binding indices must be strictly increasing and unique.
    Order {
        /// Rejected binding position.
        member: usize,
    },
    /// Shared original/final projection refusal, retaining the exact binding position.
    Projection {
        /// Rejected binding position.
        member: usize,
        /// False for the retained original, true for the final candidate.
        candidate: bool,
        /// Original model/projection error.
        error: CallerMmsModelError,
    },
}
impl core::fmt::Display for CallerMmsEventError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Workspace { required } => {
                write!(f, "event selection requires {required} mapping slots")
            }
            Self::Order { member } => write!(f, "event binding {member} is not strictly ordered"),
            Self::Projection {
                member,
                candidate,
                error,
            } => write!(f, "event binding {member} (candidate={candidate}): {error}"),
        }
    }
}
impl core::error::Error for CallerMmsEventError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Projection { error, .. } => Some(error),
            _ => None,
        }
    }
}
impl CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_> {
    /// Derive exact update footprints from this transaction's original selected assignments.
    /// Overwrites `updated` in caller scratch, ignoring its supplied value. A projection is
    /// updated when any assignment to the same scoped parent intersects it, including equal
    /// replacements and disjoint repeated-parent assignments reached through another source.
    /// Uses the original Write intersection engine for paths, ranges and opt-in branches;
    /// declaration flags, references and source/index mappings remain caller engineering.
    /// Each projection is fully validated by the common Read engine before intersection,
    /// including disabled bindings. `max_projection_work` additionally bounds the complete
    /// assignment scan/intersection across all bindings, separately from Read validation.
    /// No allocation, callbacks, model/history/queue changes or retained-state access escapes.
    /// Only use the resulting bindings on success; their prefix may change on refusal.
    /// Feed them into `collect_candidate_events` or the existing report/log event targets.
    /// # Errors
    /// Unordered bindings, missing source, invalid projection or exhausted traversal budget.
    /// Errors identify the binding; original-projection errors use `candidate: false`.
    /// # Panics
    /// Only if private immutable prepared-target invariants are violated.
    pub fn infer_event_updates(
        &self,
        bindings: &mut [CallerMmsEventBinding<'_>],
        limits: CallerMmsReadLimits,
    ) -> Result<(), CallerMmsEventError> {
        use super::super::{CallerMmsWriteLimits, branches::Intersection, repeated::overlaps};
        use crate::variable_access::{BorrowedVariableSpecification, BorrowedVariables};
        use core::cell::Cell;

        for member in 1..bindings.len() {
            if bindings[member - 1].member.index >= bindings[member].member.index {
                return Err(CallerMmsEventError::Order { member });
            }
        }
        let work = Cell::new(0);
        for (member, binding) in bindings.iter_mut().enumerate() {
            let infer = || {
                let variable = self
                    .variable(binding.member.source)
                    .ok_or(CallerMmsModelError::UnknownObject(binding.member.source))?;
                let projection = [BorrowedVariableSpecification {
                    name: variable.name,
                    alternate_access: binding.member.selection,
                }];
                self.model.measure_read_response(
                    0,
                    BorrowedVariables::from_slice(&projection),
                    limits,
                )?;
                let retained = self
                    .model
                    .get(variable.name)
                    .expect("prepared original target");
                let value = retained.value().expect("validated retained original");
                let audit = Intersection {
                    index: binding.member.source,
                    limits: CallerMmsWriteLimits {
                        max_projection_work: limits.max_projection_work,
                        ..Default::default()
                    },
                    work: &work,
                };
                let mut updated = false;
                for assignment in self.variables.iter() {
                    audit.charge()?;
                    if assignment.name == variable.name {
                        // Do not short-circuit: the complete scan has a deterministic budget.
                        updated |= overlaps(
                            &audit,
                            value,
                            retained.schema(),
                            assignment.alternate_access,
                            binding.member.selection,
                        )?;
                    }
                }
                Ok(updated)
            };
            binding.updated = infer().map_err(|error| CallerMmsEventError::Projection {
                member,
                candidate: false,
                error,
            })?;
        }
        Ok(())
    }

    /// Select sparse event mappings from immutable original/final prepared projections.
    /// Uses the common Read encoder twice per binding, with independent per-pass quotas.
    /// Compares complete encoded projection bytes (no deadband/numeric normalization).
    /// Every binding is projected even if disabled: malformed late input cannot silently pass.
    /// Declaration flags apply to Changes; explicit integrity/GI snapshot every bound member.
    /// Only the returned prefix is valid on success. Errors may change all temporary workspace;
    /// they preserve retained model/journal/outbox state. No callbacks, allocation or I/O.
    /// Feed the prefix into a candidate report plan; use a separate enabled mask for LCB
    /// selection. Counters, segmentation, deadlines and destination ownership remain explicit.
    /// # Errors
    /// Short mapping capacity, non-increasing indices or either shared projection refusal.
    pub fn collect_candidate_events<'a>(
        &self,
        bindings: &[CallerMmsEventBinding<'a>],
        enabled: TriggerOptions,
        trigger: CallerMmsEventTrigger,
        limits: CallerMmsReadLimits,
        workspace: CallerMmsEventWorkspace<'_, 'a>,
    ) -> Result<usize, CallerMmsEventError> {
        let CallerMmsEventWorkspace {
            members,
            previous,
            candidate,
        } = workspace;
        if members.len() < bindings.len() {
            return Err(CallerMmsEventError::Workspace {
                required: bindings.len(),
            });
        }
        for member in 1..bindings.len() {
            if bindings[member - 1].member.index >= bindings[member].member.index {
                return Err(CallerMmsEventError::Order { member });
            }
        }
        let mut count = 0;
        for (member, binding) in bindings.iter().enumerate() {
            let mapping = binding.member;
            let old = self
                .encode_original_projection_into(
                    mapping.source,
                    mapping.selection,
                    limits,
                    previous,
                )
                .map_err(|error| CallerMmsEventError::Projection {
                    member,
                    candidate: false,
                    error,
                })?;
            let new = self
                .encode_candidate_projection_into(
                    mapping.source,
                    mapping.selection,
                    limits,
                    candidate,
                )
                .map_err(|error| CallerMmsEventError::Projection {
                    member,
                    candidate: true,
                    error,
                })?;
            let reason = match trigger {
                CallerMmsEventTrigger::Changes => enabled.change_reason(
                    binding.declaration,
                    previous[..old] != candidate[..new],
                    binding.updated,
                ),
                CallerMmsEventTrigger::Integrity => (enabled.wire_byte() & 8 != 0).then_some(8),
                CallerMmsEventTrigger::GeneralInterrogation => {
                    (enabled.wire_byte() & 4 != 0).then_some(4)
                }
            };
            if let Some(reason) = reason {
                members[count] = CallerMmsReportMemberMapping {
                    reason: Some(reason),
                    ..mapping
                };
                count += 1;
            }
        }
        Ok(count)
    }
}
