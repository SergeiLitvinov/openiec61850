//! Owned compatibility adapter over the shared caller-capable control lifecycle.
use crate::report_control::AssociationId;
use alloc::vec::Vec;
use openiec61850_mms::data::Data;
use openiec61850_mms::server::control::{CallerControlOperation, ControlRuntime, ControlStorage};
pub use openiec61850_mms::server::control::{
    CheckOptions, CommandTermination, ControlError, ControlModel, ControlOrigin, ControlOutcome,
    ControlPolicy, ControlRequest, ControlState,
};
/// Fully validated operation passed to application code.
#[derive(Clone, Eq, PartialEq)]
pub struct ControlOperation<'a> {
    /// Requesting association.
    pub association: AssociationId,
    /// Decoded control value.
    pub value: Data<'a>,
    /// Origin metadata.
    pub origin: ControlOrigin<'a>,
    /// Eight-bit control sequence number.
    pub control_number: u8,
    /// Test-only operation flag.
    pub test: bool,
    /// Requested checks.
    pub checks: CheckOptions,
}

impl core::fmt::Debug for ControlOperation<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ControlOperation")
            .field("association", &self.association)
            .field("origin", &self.origin)
            .field("control_number", &self.control_number)
            .field("test", &self.test)
            .field("checks", &self.checks)
            .finish_non_exhaustive()
    }
}

/// Application callback that validates and executes a control operation.
pub trait ControlHandler {
    /// Application-defined execution error.
    type Error;

    /// Executes one validated operation.
    ///
    /// # Errors
    ///
    /// Returns an application-defined check or actuation error.
    fn operate(&mut self, operation: ControlOperation<'_>) -> Result<(), Self::Error>;
}

impl<F, E> ControlHandler for F
where
    F: for<'operation> FnMut(ControlOperation<'operation>) -> Result<(), E>,
{
    type Error = E;

    fn operate(&mut self, operation: ControlOperation<'_>) -> Result<(), Self::Error> {
        self(operation)
    }
}

#[derive(Clone, Debug)]
struct OwnedStorage {
    value: Vec<u8>,
    origin: Vec<u8>,
}
impl ControlStorage for OwnedStorage {
    fn value_capacity(&self) -> usize {
        usize::MAX
    }
    fn origin_capacity(&self) -> usize {
        usize::MAX
    }
    fn store(&mut self, value: &[u8], origin: &[u8]) {
        self.value.clear();
        self.value.extend_from_slice(value);
        self.origin.clear();
        self.origin.extend_from_slice(origin);
    }
    fn value(&self) -> &[u8] {
        &self.value
    }
    fn origin(&self) -> &[u8] {
        &self.origin
    }
    fn clear(&mut self) {
        self.value = Vec::new();
        self.origin = Vec::new();
    }
}
/// Owned normal/enhanced control object using the shared allocation-free lifecycle engine.
#[derive(Clone, Debug)]
pub struct ControlObject {
    runtime: ControlRuntime<OwnedStorage>,
}
fn owned<'value>(operation: &CallerControlOperation<'value>) -> ControlOperation<'value> {
    ControlOperation {
        association: operation.association,
        value: operation.value.to_owned(),
        origin: operation.origin,
        control_number: operation.control_number,
        test: operation.test,
        checks: operation.checks,
    }
}
impl ControlObject {
    /// Immutable construction policy.
    pub const fn policy(&self) -> ControlPolicy {
        self.runtime.policy()
    }
    /// Create an idle owned object; timed command storage grows only when needed.
    pub const fn new(policy: ControlPolicy) -> Self {
        Self {
            runtime: ControlRuntime::with_storage(
                policy,
                OwnedStorage {
                    value: Vec::new(),
                    origin: Vec::new(),
                },
            ),
        }
    }
    /// Current lifecycle state.
    pub const fn state(&self) -> ControlState {
        self.runtime.state()
    }
    /// Next selection expiry or scheduled activation.
    pub const fn wake_at(&self) -> Option<u64> {
        self.runtime.wake_at()
    }
    /// Select an SBO object under the shared owner/expiry policy.
    /// # Errors
    /// Direct model, conflicting owner, busy lifecycle or deadline overflow.
    pub fn select(&mut self, owner: AssociationId, now: u64) -> Result<(), ControlError> {
        self.runtime.select(owner, now)
    }
    /// Cancel the requester's original selection or scheduled operation.
    /// # Errors
    /// Requester does not own a live selection/schedule.
    pub fn cancel(&mut self, owner: AssociationId, now: u64) -> Result<(), ControlError> {
        self.runtime.cancel(owner, now)
    }
    /// Validate and execute or retain a timed request through the shared engine.
    /// # Errors
    /// Shared state, data, replay, resource or application failure.
    pub fn operate<H: ControlHandler>(
        &mut self,
        request: ControlRequest<'_>,
        now: u64,
        handler: &mut H,
    ) -> Result<ControlOutcome, ControlError<H::Error>> {
        self.runtime
            .operate(request, now, &mut |op: CallerControlOperation<'_>| {
                handler.operate(owned(&op))
            })
    }
    /// Execute a due original command once, materializing only the owned callback Data view.
    /// # Errors
    /// Stored Data or application failure; a due attempt consumes the pending command.
    pub fn poll<H: ControlHandler>(
        &mut self,
        now: u64,
        handler: &mut H,
    ) -> Result<Option<ControlOutcome>, ControlError<H::Error>> {
        self.runtime
            .poll(now, &mut |op: CallerControlOperation<'_>| {
                handler.operate(owned(&op))
            })
    }
    /// Complete the matching enhanced command.
    /// # Errors
    /// Association/control number does not match the original accepted operation.
    pub fn terminate(
        &mut self,
        association: AssociationId,
        control_number: u8,
        termination: CommandTermination,
    ) -> Result<CommandTermination, ControlError> {
        self.runtime
            .terminate(association, control_number, termination)
    }
    /// Apply original association-loss policy.
    pub fn disconnect(&mut self, association: AssociationId) {
        self.runtime.disconnect(association);
    }
}
#[cfg(test)]
mod tests {
    use openiec61850_mms::data::encode_data;

    use super::*;

    fn encoded(value: i64) -> Vec<u8> {
        let mut output = Vec::new();
        encode_data(&Data::Integer(value), &mut output).expect("encode");
        output
    }

    fn request(owner: AssociationId, value: &[u8], number: u8) -> ControlRequest<'_> {
        ControlRequest {
            association: owner,
            encoded_value: value,
            origin: ControlOrigin {
                category: 1,
                identifier: b"station",
            },
            control_number: number,
            test: false,
            checks: CheckOptions::new(true, false),
            operate_at: None,
        }
    }

    #[test]
    fn executes_direct_control_and_rejects_duplicate_number() {
        let mut control = ControlObject::new(ControlPolicy {
            model: ControlModel::Direct,
            ..ControlPolicy::default()
        });
        let value = encoded(1);
        let mut observed = Vec::new();
        {
            let mut handler = |operation: ControlOperation<'_>| {
                if let Data::Integer(value) = operation.value {
                    observed.push(value);
                }
                Ok::<_, &'static str>(())
            };
            assert_eq!(
                control.operate(request(AssociationId(1), &value, 3), 0, &mut handler),
                Ok(ControlOutcome::Completed)
            );
            assert_eq!(
                control.operate(request(AssociationId(1), &value, 3), 1, &mut handler),
                Err(ControlError::DuplicateControlNumber(3))
            );
        }
        assert_eq!(observed, [1]);
    }

    #[test]
    fn enforces_sbo_owner_and_timeout() {
        let mut control = ControlObject::new(ControlPolicy {
            selection_timeout: 10,
            ..ControlPolicy::default()
        });
        let first = AssociationId(1);
        let second = AssociationId(2);
        control.select(first, 0).expect("select");
        assert_eq!(
            control.select(second, 1),
            Err(ControlError::SelectedByAnotherAssociation)
        );
        let value = encoded(1);
        let mut handler = |_operation: ControlOperation<'_>| Ok::<_, &'static str>(());
        assert_eq!(
            control.operate(request(first, &value, 1), 10, &mut handler),
            Err(ControlError::NotSelected)
        );
    }

    #[test]
    fn schedules_and_polls_time_activated_control() {
        let mut control = ControlObject::new(ControlPolicy {
            model: ControlModel::Direct,
            ..ControlPolicy::default()
        });
        let command_value = 7_654_321;
        let value = encoded(command_value);
        let mut scheduled = request(AssociationId(4), &value, 8);
        scheduled.operate_at = Some(100);
        let request_debug = std::format!("{scheduled:?}");
        assert!(request_debug.contains("control_number: 8"));
        assert!(!request_debug.contains("encoded_value"));
        assert!(!request_debug.contains("identifier"));
        let mut values = Vec::new();
        {
            let mut handler = |operation: ControlOperation<'_>| {
                let debug = std::format!("{operation:#?}");
                assert!(debug.contains("control_number: 8"));
                assert!(!debug.contains("value:"));
                assert!(!debug.contains("identifier"));
                if let Data::Integer(value) = operation.value {
                    values.push(value);
                }
                Ok::<_, &'static str>(())
            };
            assert_eq!(
                control.operate(scheduled, 20, &mut handler),
                Ok(ControlOutcome::Scheduled)
            );
            let debug = std::format!("{control:#?}");
            assert!(debug.contains("Scheduled"));
            assert!(!debug.contains("storage"));
            assert_eq!(control.poll(99, &mut handler), Ok(None));
            assert_eq!(
                control.poll(100, &mut handler),
                Ok(Some(ControlOutcome::Completed))
            );
        }
        assert_eq!(values, [command_value]);
    }

    #[test]
    fn application_failure_consumes_sbo_selection() {
        let mut control = ControlObject::new(ControlPolicy::default());
        let owner = AssociationId(6);
        control.select(owner, 0).expect("select");
        let value = encoded(1);
        let mut handler = |_operation: ControlOperation<'_>| Err("interlock");
        assert_eq!(
            control.operate(request(owner, &value, 1), 1, &mut handler),
            Err(ControlError::Application("interlock"))
        );
        assert_eq!(control.state(), ControlState::Idle);
    }

    #[test]
    fn enhanced_control_waits_for_matching_termination() {
        let mut control = ControlObject::new(ControlPolicy {
            model: ControlModel::DirectEnhanced,
            ..ControlPolicy::default()
        });
        let owner = AssociationId(7);
        let value = encoded(1);
        let mut handler = |_operation: ControlOperation<'_>| Ok::<_, &'static str>(());
        assert_eq!(
            control.operate(request(owner, &value, 12), 0, &mut handler),
            Ok(ControlOutcome::AwaitingTermination)
        );
        assert_eq!(
            control.terminate(
                AssociationId(8),
                12,
                CommandTermination::Failure {
                    additional_cause: 3,
                },
            ),
            Err(ControlError::TerminationMismatch)
        );
        assert_eq!(
            control.terminate(owner, 12, CommandTermination::Success),
            Ok(CommandTermination::Success)
        );
        assert_eq!(control.state(), ControlState::Idle);
    }

    #[test]
    fn enhanced_sbo_and_scheduled_operation_share_termination_lifecycle() {
        let mut control = ControlObject::new(ControlPolicy {
            model: ControlModel::SelectBeforeOperateEnhanced,
            ..ControlPolicy::default()
        });
        let owner = AssociationId(9);
        let value = encoded(2);
        control.select(owner, 0).expect("select");
        let mut operation = request(owner, &value, 4);
        operation.operate_at = Some(20);
        let mut handler = |_operation: ControlOperation<'_>| Ok::<_, &'static str>(());
        assert_eq!(
            control.operate(operation, 1, &mut handler),
            Ok(ControlOutcome::Scheduled)
        );
        assert_eq!(
            control.poll(20, &mut handler),
            Ok(Some(ControlOutcome::AwaitingTermination))
        );
        control.disconnect(owner);
        assert_eq!(control.state(), ControlState::Idle);
    }
    #[test]
    fn cloned_owned_schedule_keeps_nested_callback_data_after_original_cancel() {
        let mut control = ControlObject::new(ControlPolicy {
            model: ControlModel::Direct,
            ..Default::default()
        });
        let mut wire = Vec::new();
        encode_data(&Data::Structure(alloc::vec![Data::Integer(7)]), &mut wire).unwrap();
        let mut r = request(AssociationId(1), &wire, 1);
        r.operate_at = Some(10);
        let mut calls = 0;
        let mut handler = |op: ControlOperation<'_>| {
            assert_eq!(op.value, Data::Structure(alloc::vec![Data::Integer(7)]));
            assert_eq!(op.origin.identifier, b"station");
            calls += 1;
            Ok::<_, ()>(())
        };
        control.operate(r, 0, &mut handler).unwrap();
        let mut copied = control.clone();
        control.cancel(AssociationId(1), 1).unwrap();
        assert_eq!(control.poll(10, &mut handler), Ok(None));
        assert_eq!(
            copied.poll(10, &mut handler),
            Ok(Some(ControlOutcome::Completed))
        );
        assert_eq!(copied.poll(11, &mut handler), Ok(None));
        assert_eq!(calls, 1);
    }
}
