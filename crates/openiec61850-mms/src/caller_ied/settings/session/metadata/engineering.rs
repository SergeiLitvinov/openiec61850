//! Application-provided continuous engineering lease and model provenance.
/// External provenance for one peer/logical device and original association.
/// These are application identifiers, not inferred MMS/IEC version fields.
/// Never reuse an epoch/version for a different association/model (including ABA changes).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerSettingEngineeringEvidence {
    /// Application epoch identifying the peer and original association.
    pub association_epoch: u64,
    /// Version from the application's authoritative engineering source.
    pub model_version: u64,
}
/// Application-owned engineering lease held for the complete metadata/edit workflow.
/// Implementations must prevent relevant reconfiguration while reporting evidence;
/// return None when quiescence cannot be maintained. The application binds the lease
/// to the exact peer/logical device and association. Sampling a counter alone is not
/// a lock or proof of remote atomicity. Checkpoints detect invalidation but cannot undo
/// an admitted request or visitor side effects. No allocation or platform lock is imposed.
pub trait CallerSettingEngineeringGuard {
    /// Current evidence, only while the continuous engineering lease remains valid.
    fn evidence(&self) -> Option<CallerSettingEngineeringEvidence>;
}
/// Immutable expected evidence and borrowed lease. A new model/association requires
/// a new binding and metadata capture; refresh cannot silently adopt another version.
#[derive(Clone, Copy)]
pub struct CallerSettingEngineeringBinding<'a> {
    guard: &'a dyn CallerSettingEngineeringGuard,
    expected: CallerSettingEngineeringEvidence,
}
impl<'a> CallerSettingEngineeringBinding<'a> {
    /// Bind explicitly verified peer/association/model evidence to its lease.
    pub const fn new(
        guard: &'a dyn CallerSettingEngineeringGuard,
        expected: CallerSettingEngineeringEvidence,
    ) -> Self {
        Self { guard, expected }
    }
    /// Expected external provenance, independent of local snapshot generation labels.
    pub const fn expected(self) -> CallerSettingEngineeringEvidence {
        self.expected
    }
    /// Lease still reports exactly the immutable expected evidence.
    pub fn is_current(self) -> bool {
        self.guard.evidence() == Some(self.expected)
    }
}
