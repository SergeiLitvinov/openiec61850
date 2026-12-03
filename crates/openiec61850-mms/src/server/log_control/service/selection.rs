//! Component paths over the explicit fixed LG hierarchy, using the shared AlternateAccess codec.
use super::{
    ATTRIBUTES, CallerMmsLcbAccessPolicy, CallerMmsLcbBinding, CallerMmsLcbReadTarget as Target,
    CallerMmsLcbService, CallerMmsLcbServiceContext, CallerMmsLcbServiceError as Error,
};
use crate::variable_access::{
    AlternateAccessStep, BorrowedAlternateAccess, ObjectName, VariableAccessLimits,
};
/// One original selected operation after name/path/response preflight. No transient view is retained.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsLcbSelectionAccess<'a> {
    /// Trusted association and injected time; admission never advances the process clock.
    pub context: CallerMmsLcbServiceContext,
    /// Original request-variable index, not an expanded leaf index.
    pub index: usize,
    /// Exact original variable name before AlternateAccess.
    pub name: ObjectName<'a>,
    /// Proven source in this original fixed binding.
    pub source: Target,
    /// Proven final leaf/control/group; whole structures also require structure/leaf admission.
    pub selected: Target,
    /// Exact validated request path, borrowed only for this callback.
    pub selection: BorrowedAlternateAccess<'a>,
    /// True for configuration Write; false for Read.
    pub write: bool,
}
impl<P: CallerMmsLcbAccessPolicy> CallerMmsLcbService<'_, '_, '_, '_, '_, '_, P> {
    /// Opt into named-component AlternateAccess paths for Read and scalar configuration Write.
    /// No arrays or branch aggregation are inferred. Read-target slots are needed only when the
    /// result remains a whole structure. Separate selection and final leaf permissions apply;
    /// existing configuration quiescence/atomicity and complete-PDU preflight remain unchanged.
    #[must_use]
    pub fn with_component_access(mut self) -> Self {
        self.component_access = true;
        self
    }
}
impl CallerMmsLcbBinding<'_> {
    pub(super) fn selected_target(
        &self,
        name: ObjectName<'_>,
        selection: Option<BorrowedAlternateAccess<'_>>,
        limits: VariableAccessLimits,
    ) -> Result<Target, Error> {
        let mut target = self.read_target(name, limits.max_identifier_length)?;
        if let Some(selection) = selection {
            selection.validate(limits)?;
            match selection {
                BorrowedAlternateAccess::Selection(step) => {
                    target = self.component(target, step)?;
                }
                BorrowedAlternateAccess::Path(path) => {
                    for step in path.iter() {
                        target = self.component(target, step)?;
                    }
                }
                BorrowedAlternateAccess::Branches(_) => return Err(Error::Access),
            }
        }
        Ok(target)
    }
    fn component(&self, target: Target, step: AlternateAccessStep<'_>) -> Result<Target, Error> {
        let AlternateAccessStep::Component(name) = step else {
            return Err(Error::Access);
        };
        match target {
            Target::Group if name == self.name.as_bytes() => Ok(Target::Control),
            Target::Control => ATTRIBUTES
                .into_iter()
                .find(|a| a.name().as_bytes() == name)
                .map(Target::Attribute)
                .ok_or(Error::Access),
            _ => Err(Error::Access),
        }
    }
}
