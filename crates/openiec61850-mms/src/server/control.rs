//! Direct and select-before-operate control state machines with normal and enhanced security.
//!
//! Standard baseline: IEC 61850-7-2:2010+A1:2020 CSV, Edition 2.1, and IEC
//! 61850-8-1:2011+A1:2020 CSV, Edition 2.1. Verification: `PROVISIONAL`.

use core::convert::Infallible;
use core::error::Error;
use core::fmt;

use crate::data::{BorrowedData, DataError, DataLimits, decode_data_borrowed_with_limits};

/// Stable application-defined association identity; authentication remains external.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct AssociationId(pub u64);

/// Control model and security mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlModel {
    /// Direct operate with normal security.
    Direct,
    /// Select-before-operate with normal security.
    SelectBeforeOperate,
    /// Direct operate followed by command termination.
    DirectEnhanced,
    /// Select-before-operate followed by command termination.
    SelectBeforeOperateEnhanced,
}

impl ControlModel {
    const fn requires_selection(self) -> bool {
        matches!(
            self,
            Self::SelectBeforeOperate | Self::SelectBeforeOperateEnhanced
        )
    }

    const fn is_enhanced(self) -> bool {
        matches!(
            self,
            Self::DirectEnhanced | Self::SelectBeforeOperateEnhanced
        )
    }
}

/// Control origin metadata.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ControlOrigin<'a> {
    /// Origin category encoded by the ACSI mapping.
    pub category: u8,
    /// Origin identifier bytes.
    pub identifier: &'a [u8],
}

impl fmt::Debug for ControlOrigin<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlOrigin")
            .field("category", &self.category)
            .finish_non_exhaustive()
    }
}

/// Optional interlocking and synchrocheck requests.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CheckOptions(u8);

impl CheckOptions {
    const INTERLOCK: u8 = 1 << 0;
    const SYNCHROCHECK: u8 = 1 << 1;

    /// Creates check options.
    #[must_use]
    pub const fn new(interlock: bool, synchrocheck: bool) -> Self {
        let mut bits = 0;
        if interlock {
            bits |= Self::INTERLOCK;
        }
        if synchrocheck {
            bits |= Self::SYNCHROCHECK;
        }
        Self(bits)
    }

    /// Returns whether interlock checking was requested.
    #[must_use]
    pub const fn interlock(self) -> bool {
        self.0 & Self::INTERLOCK != 0
    }

    /// Returns whether synchrocheck was requested.
    #[must_use]
    pub const fn synchrocheck(self) -> bool {
        self.0 & Self::SYNCHROCHECK != 0
    }
}

/// Borrowed control request accepted by the state machine.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ControlRequest<'a> {
    /// Requesting association.
    pub association: AssociationId,
    /// Complete encoded MMS Data control value.
    pub encoded_value: &'a [u8],
    /// Origin metadata.
    pub origin: ControlOrigin<'a>,
    /// Eight-bit control sequence number.
    pub control_number: u8,
    /// Test-only operation flag.
    pub test: bool,
    /// Requested checks.
    pub checks: CheckOptions,
    /// Optional absolute activation time in the caller's monotonic time domain.
    pub operate_at: Option<u64>,
}

impl fmt::Debug for ControlRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlRequest")
            .field("association", &self.association)
            .field("origin", &self.origin)
            .field("control_number", &self.control_number)
            .field("test", &self.test)
            .field("checks", &self.checks)
            .field("scheduled", &self.operate_at.is_some())
            .finish_non_exhaustive()
    }
}

/// Fully validated operation passed to application code.
#[derive(Clone, Eq, PartialEq)]
pub struct CallerControlOperation<'a> {
    /// Requesting association.
    pub association: AssociationId,
    /// Decoded control value.
    pub value: BorrowedData<'a>,
    /// Origin metadata.
    pub origin: ControlOrigin<'a>,
    /// Eight-bit control sequence number.
    pub control_number: u8,
    /// Test-only operation flag.
    pub test: bool,
    /// Requested checks.
    pub checks: CheckOptions,
}

impl fmt::Debug for CallerControlOperation<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallerControlOperation")
            .field("association", &self.association)
            .field("origin", &self.origin)
            .field("control_number", &self.control_number)
            .field("test", &self.test)
            .field("checks", &self.checks)
            .finish_non_exhaustive()
    }
}

/// Application callback that validates and executes a control operation.
pub trait CallerControlHandler {
    /// Application-defined execution error.
    type Error;

    /// Executes one validated operation.
    ///
    /// # Errors
    ///
    /// Returns an application-defined check or actuation error.
    fn operate(&mut self, operation: CallerControlOperation<'_>) -> Result<(), Self::Error>;
}

impl<F, E> CallerControlHandler for F
where
    F: for<'operation> FnMut(CallerControlOperation<'operation>) -> Result<(), E>,
{
    type Error = E;

    fn operate(&mut self, operation: CallerControlOperation<'_>) -> Result<(), Self::Error> {
        self(operation)
    }
}

/// Observable control-object state.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ControlState {
    /// No selection or scheduled operation exists.
    #[default]
    Idle,
    /// An association owns a selection until its absolute deadline.
    Selected {
        /// Selecting association.
        owner: AssociationId,
        /// Absolute selection deadline.
        deadline: u64,
    },
    /// A validated operation waits for its activation time.
    Scheduled {
        /// Scheduling association.
        owner: AssociationId,
        /// Absolute activation time.
        operate_at: u64,
    },
    /// An enhanced-security command awaits its termination indication.
    AwaitingTermination {
        /// Association that issued the command.
        owner: AssociationId,
        /// Control sequence number to correlate with termination.
        control_number: u8,
    },
}

/// Control-object resource and lifecycle policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ControlPolicy {
    /// Direct or SBO behavior.
    pub model: ControlModel,
    /// Selection duration in caller-defined monotonic units.
    pub selection_timeout: u64,
    /// Maximum complete MMS Data control value size.
    pub max_value_size: usize,
    /// Maximum origin identifier bytes.
    pub max_origin_size: usize,
    /// Whether scheduled operations are cancelled when their association disconnects.
    pub cancel_scheduled_on_disconnect: bool,
}

impl Default for ControlPolicy {
    fn default() -> Self {
        Self {
            model: ControlModel::SelectBeforeOperate,
            selection_timeout: 10_000,
            max_value_size: 1024 * 1024,
            max_origin_size: 64,
            cancel_scheduled_on_disconnect: true,
        }
    }
}

/// Successful operate disposition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlOutcome {
    /// Application handler completed synchronously.
    Completed,
    /// Operation was accepted for later activation.
    Scheduled,
    /// Operate was accepted and requires a later command termination indication.
    AwaitingTermination,
}

/// Result conveyed by an enhanced-security command termination indication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommandTermination {
    /// Physical operation completed successfully.
    Success,
    /// Physical operation failed after the Operate request was accepted.
    Failure {
        /// Application/ACSI additional-cause code; interpretation belongs to the mapping layer.
        additional_cause: u16,
    },
}

/// Control state, validation, or application failure.
#[derive(Clone, Eq, PartialEq)]
pub enum ControlError<E = Infallible> {
    /// Selection is unavailable for direct controls.
    SelectionNotSupported,
    /// Another association owns the selection.
    SelectedByAnotherAssociation,
    /// SBO operation has no valid selection owned by the requester.
    NotSelected,
    /// A scheduled operation already occupies the object.
    Busy,
    /// Selection timeout arithmetic overflowed.
    TimeOverflow,
    /// Activation time is earlier than `now`.
    ActivationInPast,
    /// Origin identifier exceeds the configured bound.
    OriginLimit(usize),
    /// The same association repeated its last successful `ctlNum`.
    DuplicateControlNumber(u8),
    /// Termination does not match the pending enhanced-security command.
    TerminationMismatch,
    /// MMS Data validation failed.
    Data(DataError),
    /// Application check or actuation failed.
    Application(E),
}
// Do not invoke opaque backend/application formatters through ordinary diagnostics.
impl<E: core::fmt::Debug> core::fmt::Debug for ControlError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::SelectionNotSupported => f.write_str("SelectionNotSupported"),
            Self::SelectedByAnotherAssociation => f.write_str("SelectedByAnotherAssociation"),
            Self::NotSelected => f.write_str("NotSelected"),
            Self::Busy => f.write_str("Busy"),
            Self::TimeOverflow => f.write_str("TimeOverflow"),
            Self::ActivationInPast => f.write_str("ActivationInPast"),
            Self::OriginLimit(value_0) => f.debug_tuple("OriginLimit").field(value_0).finish(),
            Self::DuplicateControlNumber(value_0) => f
                .debug_tuple("DuplicateControlNumber")
                .field(value_0)
                .finish(),
            Self::TerminationMismatch => f.write_str("TerminationMismatch"),
            Self::Data(value_0) => f.debug_tuple("Data").field(value_0).finish(),
            Self::Application(_) => f.debug_tuple("Application").field(&"[REDACTED]").finish(),
        }
    }
}

impl<E: fmt::Display> fmt::Display for ControlError<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SelectionNotSupported => formatter.write_str("direct control cannot be selected"),
            Self::SelectedByAnotherAssociation => {
                formatter.write_str("control is selected by another association")
            }
            Self::NotSelected => formatter.write_str("control is not selected by this association"),
            Self::Busy => formatter.write_str("control has a scheduled operation"),
            Self::TimeOverflow => formatter.write_str("control selection deadline overflow"),
            Self::ActivationInPast => formatter.write_str("control activation time is in the past"),
            Self::OriginLimit(limit) => write!(formatter, "control origin exceeds limit {limit}"),
            Self::DuplicateControlNumber(number) => {
                write!(formatter, "duplicate control number {number}")
            }
            Self::TerminationMismatch => {
                formatter.write_str("command termination does not match pending operation")
            }
            Self::Data(error) => error.fmt(formatter),
            Self::Application(_) => formatter.write_str("control application failed"),
        }
    }
}

impl<E: Error + 'static> Error for ControlError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Data(error) => Some(error),
            Self::Application(error) => Some(error),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
struct ScheduledOperation {
    association: AssociationId,
    origin_category: u8,
    control_number: u8,
    test: bool,
    checks: CheckOptions,
    operate_at: u64,
}

/// Shared Direct/SBO normal/enhanced control lifecycle over explicit scheduled-command storage.
/// Uses the original injected-time policy and one pending operation. No model edits, I/O,
/// wire replies or CO attribute authorization are inferred; those remain mapping/application work.
#[derive(Clone)]
pub struct ControlRuntime<S> {
    storage: S,
    policy: ControlPolicy,
    state: ControlState,
    scheduled: Option<ScheduledOperation>,
    last_successful: Option<(AssociationId, u8)>,
}

impl<S> fmt::Debug for ControlRuntime<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlRuntime")
            .field("policy", &self.policy)
            .field("state", &self.state)
            .field("last_successful", &self.last_successful)
            .finish_non_exhaustive()
    }
}

impl<S: ControlStorage> ControlRuntime<S> {
    /// Recover command storage, administratively abandoning this lifecycle without executing it.
    /// This is not a resumable transfer and sends no cancellation or termination indication.
    pub fn into_storage(self) -> S {
        self.storage
    }
    /// Earliest selection expiry or scheduled activation in the application's monotonic units.
    pub const fn wake_at(&self) -> Option<u64> {
        match self.state {
            ControlState::Selected { deadline, .. } => Some(deadline),
            ControlState::Scheduled { operate_at, .. } => Some(operate_at),
            _ => None,
        }
    }

    /// Immutable construction policy; excludes lifecycle and command state.
    pub const fn policy(&self) -> ControlPolicy {
        self.policy
    }

    /// Creates an idle control object.
    pub const fn with_storage(policy: ControlPolicy, storage: S) -> Self {
        Self {
            storage,
            policy,
            state: ControlState::Idle,
            scheduled: None,
            last_successful: None,
        }
    }

    /// Returns the observable lifecycle state.
    #[must_use]
    pub const fn state(&self) -> ControlState {
        self.state
    }

    /// Selects an SBO control for one association.
    ///
    /// Expired selections are reclaimed before ownership is evaluated.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] for direct controls, another owner, busy state, or time overflow.
    pub fn select(
        &mut self,
        owner: AssociationId,
        now: u64,
    ) -> Result<(), ControlError<Infallible>> {
        if !self.policy.model.requires_selection() {
            return Err(ControlError::SelectionNotSupported);
        }
        self.expire_selection(now);
        match self.state {
            ControlState::Idle => {
                let deadline = now
                    .checked_add(self.policy.selection_timeout)
                    .ok_or(ControlError::TimeOverflow)?;
                self.state = ControlState::Selected { owner, deadline };
                Ok(())
            }
            ControlState::Selected {
                owner: selected, ..
            } if selected == owner => Ok(()),
            ControlState::Selected { .. } => Err(ControlError::SelectedByAnotherAssociation),
            ControlState::Scheduled { .. } | ControlState::AwaitingTermination { .. } => {
                Err(ControlError::Busy)
            }
        }
    }

    /// Cancels a valid selection owned by the association.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::NotSelected`] when the requester does not own a valid selection.
    pub fn cancel(
        &mut self,
        owner: AssociationId,
        now: u64,
    ) -> Result<(), ControlError<Infallible>> {
        self.expire_selection(now);
        if matches!(self.state, ControlState::Selected { owner: selected, .. } | ControlState::Scheduled { owner: selected, .. } if selected == owner)
        {
            self.scheduled = None;
            self.storage.clear();
            self.state = ControlState::Idle;
            Ok(())
        } else {
            Err(ControlError::NotSelected)
        }
    }

    /// Validates and executes or schedules an operation.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] for state/replay/resource violations, invalid MMS Data, or an
    /// application handler failure. SBO selection is consumed after a valid operate attempt.
    pub fn operate<H>(
        &mut self,
        request: ControlRequest<'_>,
        now: u64,
        handler: &mut H,
    ) -> Result<ControlOutcome, ControlError<H::Error>>
    where
        H: CallerControlHandler,
    {
        self.expire_selection(now);
        self.validate_request(request, now)?;
        self.require_operation_state(request.association)?;
        if request
            .operate_at
            .is_some_and(|operate_at| operate_at > now)
        {
            let operate_at = request.operate_at.ok_or(ControlError::ActivationInPast)?;
            if request.encoded_value.len() > self.storage.value_capacity() {
                return Err(ControlError::Data(DataError::ResourceLimitExceeded {
                    resource: "scheduled control value storage",
                    limit: self.storage.value_capacity(),
                }));
            }
            if request.origin.identifier.len() > self.storage.origin_capacity() {
                return Err(ControlError::OriginLimit(self.storage.origin_capacity()));
            }
            self.storage
                .store(request.encoded_value, request.origin.identifier);
            self.scheduled = Some(ScheduledOperation {
                association: request.association,
                origin_category: request.origin.category,
                control_number: request.control_number,
                test: request.test,
                checks: request.checks,
                operate_at,
            });
            self.state = ControlState::Scheduled {
                owner: request.association,
                operate_at,
            };
            return Ok(ControlOutcome::Scheduled);
        }
        if self.policy.model.requires_selection() {
            self.state = ControlState::Idle;
        }
        let value = self.decode_value(request.encoded_value)?;
        handler
            .operate(CallerControlOperation {
                association: request.association,
                value,
                origin: request.origin,
                control_number: request.control_number,
                test: request.test,
                checks: request.checks,
            })
            .map_err(ControlError::Application)?;
        self.last_successful = Some((request.association, request.control_number));
        Ok(self.finish_accepted(request.association, request.control_number))
    }

    /// Reclaim an expired selection and execute a due time-activated operation.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] for invalid stored data or an application failure. The scheduled
    /// state is consumed on every due execution attempt.
    pub fn poll<H>(
        &mut self,
        now: u64,
        handler: &mut H,
    ) -> Result<Option<ControlOutcome>, ControlError<H::Error>>
    where
        H: CallerControlHandler,
    {
        self.expire_selection(now);
        let Some(scheduled) = self.scheduled.as_ref() else {
            return Ok(None);
        };
        if now < scheduled.operate_at {
            return Ok(None);
        }
        let scheduled = self.scheduled.take().ok_or(ControlError::Busy)?;
        self.state = ControlState::Idle;
        let result = (|| {
            let value = self.decode_value(self.storage.value())?;
            handler
                .operate(CallerControlOperation {
                    association: scheduled.association,
                    value,
                    origin: ControlOrigin {
                        category: scheduled.origin_category,
                        identifier: self.storage.origin(),
                    },
                    control_number: scheduled.control_number,
                    test: scheduled.test,
                    checks: scheduled.checks,
                })
                .map_err(ControlError::Application)
        })();
        self.storage.clear();
        result?;
        self.last_successful = Some((scheduled.association, scheduled.control_number));
        Ok(Some(self.finish_accepted(
            scheduled.association,
            scheduled.control_number,
        )))
    }

    /// Completes an accepted enhanced-security command and releases the control object.
    ///
    /// The returned value is ready for the MMS/ACSI mapping layer to encode as CommandTermination.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::TerminationMismatch`] unless association and `ctlNum` match the
    /// pending command.
    pub fn terminate(
        &mut self,
        association: AssociationId,
        control_number: u8,
        termination: CommandTermination,
    ) -> Result<CommandTermination, ControlError> {
        if self.state
            != (ControlState::AwaitingTermination {
                owner: association,
                control_number,
            })
        {
            return Err(ControlError::TerminationMismatch);
        }
        self.state = ControlState::Idle;
        Ok(termination)
    }

    /// Applies association-loss policy to selections and scheduled commands.
    pub fn disconnect(&mut self, association: AssociationId) {
        if self
            .last_successful
            .is_some_and(|(owner, _)| owner == association)
        {
            self.last_successful = None;
        }
        match self.state {
            ControlState::Selected { owner, .. } if owner == association => {
                self.state = ControlState::Idle;
            }
            ControlState::Scheduled { owner, .. }
                if owner == association && self.policy.cancel_scheduled_on_disconnect =>
            {
                self.scheduled = None;
                self.storage.clear();
                self.state = ControlState::Idle;
            }
            ControlState::AwaitingTermination { owner, .. } if owner == association => {
                self.state = ControlState::Idle;
            }
            _ => {}
        }
    }

    fn expire_selection(&mut self, now: u64) {
        if matches!(self.state, ControlState::Selected { deadline, .. } if now >= deadline) {
            self.state = ControlState::Idle;
        }
    }

    fn validate_request<E>(
        &self,
        request: ControlRequest<'_>,
        now: u64,
    ) -> Result<(), ControlError<E>> {
        if request.origin.identifier.len() > self.policy.max_origin_size {
            return Err(ControlError::OriginLimit(self.policy.max_origin_size));
        }
        if request
            .operate_at
            .is_some_and(|operate_at| operate_at < now)
        {
            return Err(ControlError::ActivationInPast);
        }
        if self.last_successful == Some((request.association, request.control_number)) {
            return Err(ControlError::DuplicateControlNumber(request.control_number));
        }
        self.decode_value(request.encoded_value)?;
        Ok(())
    }

    fn require_operation_state<E>(
        &self,
        association: AssociationId,
    ) -> Result<(), ControlError<E>> {
        match (self.policy.model.requires_selection(), self.state) {
            (false, ControlState::Idle) => Ok(()),
            (false, _) => Err(ControlError::Busy),
            (true, ControlState::Selected { owner, .. }) if owner == association => Ok(()),
            (true, ControlState::Selected { .. }) => {
                Err(ControlError::SelectedByAnotherAssociation)
            }
            (true, ControlState::Idle) => Err(ControlError::NotSelected),
            (true, ControlState::Scheduled { .. } | ControlState::AwaitingTermination { .. }) => {
                Err(ControlError::Busy)
            }
        }
    }

    fn finish_accepted(
        &mut self,
        association: AssociationId,
        control_number: u8,
    ) -> ControlOutcome {
        if self.policy.model.is_enhanced() {
            self.state = ControlState::AwaitingTermination {
                owner: association,
                control_number,
            };
            ControlOutcome::AwaitingTermination
        } else {
            ControlOutcome::Completed
        }
    }

    fn decode_value<'a, E>(&self, input: &'a [u8]) -> Result<BorrowedData<'a>, ControlError<E>> {
        decode_data_borrowed_with_limits(
            input,
            DataLimits {
                max_encoded_size: self.policy.max_value_size,
                max_value_octets: self.policy.max_value_size,
                ..DataLimits::default()
            },
        )
        .map_err(ControlError::Data)
    }
}

mod storage;
pub use storage::{CallerControlObject, CallerControlStorage, ControlStorage};
