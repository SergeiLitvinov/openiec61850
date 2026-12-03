//! Copied local source lineage, stamped only by validated original-definition staging.
use crate::server::{CallerMmsModelVersion, CallerNamedListBindingError, CallerNamedListIdentity};
/// Exact local source lineage of one frozen window. Not authentication or normative ConfRev proof.
/// Safe callers may inspect/copy observed proofs but cannot manufacture or install them.
/// ```compile_fail,E0451
/// use openiec61850_mms::server::*;
/// let _ = CallerMmsReportProvenance {
///     model: CallerMmsModelVersion { namespace: 1, generation: 1 },
///     dataset: CallerNamedListIdentity { namespace: 2, slot: 0, generation: 1 },
///     revision: 1,
/// };
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerMmsReportProvenance {
    model: CallerMmsModelVersion,
    dataset: CallerNamedListIdentity,
    revision: u32,
}
impl CallerMmsReportProvenance {
    pub(in crate::server) const fn new(
        model: CallerMmsModelVersion,
        dataset: CallerNamedListIdentity,
        revision: u32,
    ) -> Self {
        Self {
            model,
            dataset,
            revision,
        }
    }
    /// Original model structural lineage; ordinary process values may change later.
    pub const fn model(self) -> CallerMmsModelVersion {
        self.model
    }
    /// Original registry namespace/slot/nonwrapping definition generation.
    pub const fn dataset(self) -> CallerNamedListIdentity {
        self.dataset
    }
    /// Explicit original engineering revision, never automatically incremented.
    pub const fn configuration_revision(self) -> u32 {
        self.revision
    }
}
/// Refusal before relabelling, accumulating or capturing a named source window.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsReportProvenanceError {
    /// The target was not lent by an installed RCB service with copied engineering metadata.
    ServiceBinding,
    /// Original model lacks an explicit namespace/version, or its version changed.
    ModelVersion,
    /// Original retained definition/reference/size/visibility refused.
    Dataset(CallerNamedListBindingError),
    /// A complete retained-definition member does not resolve in the original model/profile.
    Projection {
        /// Original definition member.
        member: usize,
        /// Original model/selection/quota refusal.
        error: crate::server::CallerMmsModelError,
    },
    /// An event mapping is missing or contradicts the original Write parent or selection.
    Member {
        /// Rejected declaration or original DataSet member position.
        member: usize,
    },
    /// Group source descriptions do not cover exactly the original targets in order.
    Targets {
        /// Original destination count.
        targets: usize,
        /// Supplied source count.
        sources: usize,
    },
    /// Original membership traversal exhausted the explicit projection-work budget.
    Work,
    /// A pending window is legacy or belongs to another definition/model/revision.
    Window,
}
impl core::fmt::Display for CallerMmsReportProvenanceError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "report source provenance: {self:?}")
    }
}
impl core::error::Error for CallerMmsReportProvenanceError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Dataset(e) => Some(e),
            Self::Projection { error, .. } => Some(error),
            _ => None,
        }
    }
}
