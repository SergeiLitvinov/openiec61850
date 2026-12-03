//! Transport-independent acknowledged RCB transitions shared by native and Rust bindings.
use super::{CallerBrcbStart, CallerRcbLifecycleError, CallerRcbPhase, CallerRcbRecovery};
use core::convert::Infallible;
/// Immutable class/startup policy. Resume never implicitly purges or rewrites configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerRcbPolicy {
    /// URCB reads enabled/reserved before acquiring Resv.
    Unbuffered,
    /// BRCB explicitly selects optional ResvTms and fresh/resume startup.
    Buffered {
        /// Whether reservation was requested and must be explicitly released.
        reservation: bool,
        /// Fresh configuration or checked resume EntryID.
        start: CallerBrcbStart,
    },
}
/// Pure original-ID lifecycle. The binding owns immutable configuration, typed response
/// validation, admission, cancellation and storage. No transport, allocator or Drop I/O.
#[derive(Clone, Copy, Debug)]
pub struct CallerRcbLifecycle {
    policy: CallerRcbPolicy,
    pub(super) phase: CallerRcbPhase,
    pub(super) pending: Option<u32>,
    pub(super) deadline: u64,
    pub(super) lease_possible: bool,
    pub(super) mutation_possible: bool,
    pub(super) verifying: bool,
}
impl CallerRcbLifecycle {
    /// Start only after the binding validates immutable configuration/reference and association.
    pub const fn new(policy: CallerRcbPolicy, deadline_ms: u64) -> Self {
        Self {
            policy,
            phase: CallerRcbPhase::ReadEnabled,
            pending: None,
            deadline: deadline_ms,
            lease_possible: false,
            mutation_possible: false,
            verifying: false,
        }
    }
    /// Current acknowledged state.
    pub const fn phase(&self) -> CallerRcbPhase {
        self.phase
    }
    /// Exact original pending request; failure does not imply local retirement.
    pub const fn pending(&self) -> Option<u32> {
        self.pending
    }
    /// Current explicit group deadline.
    pub const fn deadline_ms(&self) -> u64 {
        self.deadline
    }
    /// Immutable startup policy.
    pub const fn policy(&self) -> CallerRcbPolicy {
        self.policy
    }
    /// Resume common-configuration phases use Read, rather than Write.
    pub const fn verifying_configuration(&self) -> bool {
        self.verifying
    }
    /// Recovery does not prove remote rollback or release.
    pub const fn recovery(&self) -> CallerRcbRecovery {
        CallerRcbRecovery {
            phase: self.phase,
            lease_possible: self.lease_possible,
            mutation_possible: self.mutation_possible,
        }
    }
    /// Whether the current request is a scalar Read.
    pub fn reading(&self) -> bool {
        matches!(
            self.phase,
            CallerRcbPhase::ReadEnabled | CallerRcbPhase::ReadReserved
        ) || self.verifying
    }
    /// Preflight one request before original transport admission; refusal changes no metadata.
    /// Active/Complete/Failed have no automatic request.
    /// # Errors
    /// Pending acknowledgement or unchanged group deadline has expired.
    pub fn preflight<E>(&self, now_ms: u64) -> Result<bool, CallerRcbLifecycleError<E>> {
        if matches!(
            self.phase,
            CallerRcbPhase::Active | CallerRcbPhase::Complete | CallerRcbPhase::Failed
        ) {
            return Ok(false);
        }
        if now_ms >= self.deadline {
            return Err(CallerRcbLifecycleError::Deadline);
        }
        if self.pending.is_some() {
            return Err(CallerRcbLifecycleError::InvalidState);
        }
        Ok(true)
    }
    /// Commit only an already admitted original request. Never called on queue refusal.
    /// # Errors
    /// Inactive/pending/expired lifecycle; metadata remains unchanged.
    pub fn admit<E>(&mut self, id: u32, now_ms: u64) -> Result<(), CallerRcbLifecycleError<E>> {
        if !self.preflight(now_ms)? {
            return Err(CallerRcbLifecycleError::InvalidState);
        }
        if !self.reading() {
            self.mutation_possible = true;
        }
        if self.phase == CallerRcbPhase::Reserve {
            self.lease_possible = true;
        }
        self.pending = Some(id);
        Ok(())
    }
    fn reservation(&self) -> bool {
        matches!(
            self.policy,
            CallerRcbPolicy::Unbuffered
                | CallerRcbPolicy::Buffered {
                    reservation: true,
                    ..
                }
        )
    }
    fn resume(&self) -> bool {
        matches!(
            self.policy,
            CallerRcbPolicy::Buffered {
                start: CallerBrcbStart::Resume(_),
                ..
            }
        )
    }
    /// Commit a fully checked positive acknowledgement after original typed retirement.
    /// Binding must validate exact scalar shape/configuration/value, not merely service success.
    /// # Errors
    /// Wrong ID, inactive or failed state. Failure preserves all metadata and uncertainty.
    pub fn acknowledge<E>(
        &mut self,
        id: u32,
    ) -> Result<CallerRcbPhase, CallerRcbLifecycleError<E>> {
        use CallerRcbPhase as P;
        if self.pending != Some(id) || matches!(self.phase, P::Failed | P::Active | P::Complete) {
            return Err(CallerRcbLifecycleError::InvalidState);
        }
        let next = match self.phase {
            P::ReadEnabled => {
                if self.resume() {
                    self.verifying = true;
                    P::DataSet
                } else if matches!(self.policy, CallerRcbPolicy::Unbuffered) {
                    P::ReadReserved
                } else if self.reservation() {
                    P::Reserve
                } else {
                    P::DataSet
                }
            }
            P::ReadReserved => P::Reserve,
            P::Reserve => {
                if self.resume() {
                    P::EntryId
                } else {
                    P::DataSet
                }
            }
            P::DataSet => P::ReportId,
            P::ReportId => P::Options,
            P::Options => P::Triggers,
            P::Triggers => P::BufferTime,
            P::BufferTime => P::IntegrityPeriod,
            P::IntegrityPeriod => {
                if self.verifying {
                    self.verifying = false;
                    if self.reservation() {
                        P::Reserve
                    } else {
                        P::EntryId
                    }
                } else if matches!(
                    self.policy,
                    CallerRcbPolicy::Buffered {
                        start: CallerBrcbStart::Fresh { purge: true },
                        ..
                    }
                ) {
                    P::PurgeBuffer
                } else {
                    P::Enable
                }
            }
            P::EntryId | P::PurgeBuffer => P::Enable,
            P::Enable | P::GeneralInterrogation => P::Active,
            P::Disable => {
                if self.reservation() {
                    P::Release
                } else {
                    P::Complete
                }
            }
            P::Release => {
                self.lease_possible = false;
                P::Complete
            }
            _ => return Err(CallerRcbLifecycleError::InvalidState),
        };
        self.pending = None;
        self.phase = next;
        Ok(next)
    }
    /// Latch failed state without erasing the pending original ID or remote uncertainty.
    pub fn fail(&mut self) {
        self.phase = CallerRcbPhase::Failed;
    }
    /// Commit exact local retirement after confirmed negative/denial or explicit cancellation.
    /// This stops the plan and never assumes release/rollback.
    /// # Errors
    /// Wrong ID, preserving pending state and uncertainty.
    pub fn retire<E>(&mut self, id: u32) -> Result<(), CallerRcbLifecycleError<E>> {
        if self.pending != Some(id) {
            return Err(CallerRcbLifecycleError::InvalidState);
        }
        self.fail();
        self.pending = None;
        Ok(())
    }
    fn begin(
        &mut self,
        phase: CallerRcbPhase,
        deadline: u64,
    ) -> Result<(), CallerRcbLifecycleError<Infallible>> {
        if self.phase != CallerRcbPhase::Active || self.pending.is_some() {
            return Err(CallerRcbLifecycleError::InvalidState);
        }
        self.phase = phase;
        self.deadline = deadline;
        Ok(())
    }
    /// Start explicit GI with one new group deadline; ACK is not report delivery.
    /// # Errors
    /// Subscription is not Active or has a pending request.
    pub fn begin_gi(&mut self, deadline: u64) -> Result<(), CallerRcbLifecycleError<Infallible>> {
        self.begin(CallerRcbPhase::GeneralInterrogation, deadline)
    }
    /// Start acknowledged disable/release with one new group deadline.
    /// # Errors
    /// Subscription is not Active or has a pending request.
    pub fn begin_unsubscribe(
        &mut self,
        deadline: u64,
    ) -> Result<(), CallerRcbLifecycleError<Infallible>> {
        self.begin(CallerRcbPhase::Disable, deadline)
    }
}
