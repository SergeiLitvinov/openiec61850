//! Application control client: direct/SBO normal/enhanced with online structure validation.
//! Standard baseline: IEC 61850-8-1:2011+A1:2020 Ed.2.1. Verification: PROVISIONAL.
//! A successful Oper write is acceptance, not enhanced command termination.
#[cfg(feature = "std")]
use crate::ied::blocking::BlockingIedClient;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
mod open;
mod polling;
pub use open::{ControlOpenContinuation, ControlOpenEvent};
pub use polling::{ControlAction, ControlStepContinuation, ControlStepEvent};

use super::blocking::IedError;
use crate::{
    BitString,
    client::{MmsClientEvent, ServiceResult},
    data::{Data, encode_data},
    data_reference::DataReference,
    runner::OwnedData,
    variable_access::{
        information_report::OwnedInformationReport,
        type_description::{TypeDescription, TypeLimits},
    },
};
use openiec61850_platform::{ByteStream, OperationContext};
#[cfg(feature = "std")]
use std::time::Duration;

pub use crate::caller_ied::control::{ControlChecks, ControlModel, ControlOrigin};
/// Parameters retained consistently through select/operate/cancel.
#[derive(Clone)]
pub struct ControlCommand<'a> {
    /// Requested typed control value.
    pub value: Data<'a>,
    /// Application origin identity.
    pub origin: ControlOrigin<'a>,
    /// Explicit IEC eight-octet UTC timestamp; no wall clock is invented.
    pub timestamp: [u8; 8],
    /// Optional activation time; only sent if peer metadata contains operTm.
    pub operate_at: Option<[u8; 8]>,
    /// Test command flag.
    pub test: bool,
    /// Requested interlocks.
    pub checks: ControlChecks,
}

impl core::fmt::Debug for ControlCommand<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ControlCommand")
            .field("origin", &self.origin)
            .field("test", &self.test)
            .field("checks", &self.checks)
            .field(
                "scheduled",
                &crate::caller_ied::control::scheduled_activation(self.operate_at),
            )
            .finish_non_exhaustive()
    }
}
impl ControlCommand<'_> {
    fn payload<'a>(
        &'a self,
        schema: &TypeDescription,
        number: u8,
        normalize_time: bool,
    ) -> Result<Data<'a>, &'static str> {
        if self.origin.category > 8 || self.origin.identifier.len() > 64 {
            return Err("invalid control origin");
        }
        let TypeDescription::Structure(fields) = schema else {
            return Err("control attribute is not a structure");
        };
        if fields.len() > 7 {
            return Err("unsupported control structure");
        }
        let mut values = Vec::with_capacity(fields.len());
        let mut names = alloc::collections::BTreeSet::new();
        for field in fields {
            let name = field.name.as_deref().ok_or("unnamed control component")?;
            if !names.insert(name) {
                return Err("duplicate control component");
            }
            values.push(match name {
                b"ctlVal" => self.value.clone(),
                b"operTm" => Data::UtcTime(self.operate_at.as_ref().unwrap_or(&[0; 8])),
                b"origin" => Data::Structure(vec![
                    Data::Integer(i64::from(self.origin.category)),
                    Data::OctetString(self.origin.identifier),
                ]),
                b"ctlNum" => Data::Unsigned(u64::from(number)),
                b"T" => Data::UtcTime(if normalize_time {
                    &[0; 8]
                } else {
                    &self.timestamp
                }),
                b"Test" => Data::Boolean(self.test),
                b"Check" => Data::BitString(BitString {
                    unused_bits: 6,
                    bytes: &self.checks.0,
                }),
                _ => return Err("unsupported control component"),
            });
        }
        for required in [b"ctlVal".as_slice(), b"origin", b"ctlNum", b"T", b"Test"] {
            if !names.contains(required) {
                return Err("missing control component");
            }
        }
        if self.operate_at.is_some() && !names.contains(b"operTm".as_slice()) {
            return Err("peer does not support time-activated control");
        }
        let value = Data::Structure(values);
        if !schema.accepts_value(&value) {
            return Err("control value does not match peer metadata");
        }
        Ok(value)
    }
}
pub use crate::caller_ied::control::CommandTermination;
/// A control object bound to one association and its online model.
/// Drop with a selection/uncertain operation disconnects; no hidden Cancel or replay is sent.
#[cfg(feature = "std")]
pub struct ControlClient<'s, 'a, S: ByteStream> {
    client: &'s mut BlockingIedClient<'a, S>,
    reference: String,
    oper: DataReference,
    schema: TypeDescription,
    model: ControlModel,
    number: u16,
    selection: Option<Vec<u8>>,
    outstanding: bool,
    origin: Option<(u8, Vec<u8>)>,
    termination: Option<CommandTermination>,
    active_key: Option<Vec<u8>>,
    scheduled: bool,
}
/// Move-only command state tied to its original IED client, with no retained borrowed pointers.
/// While suspended, do not poll or consume reports outside the resumed control. Dropping this
/// token leaves the client suspended; destroy/disconnect that client to discard remote ownership.
pub struct ControlContinuation {
    identity: crate::ied::ClientIdentity<()>,
    reference: String,
    oper: DataReference,
    schema: TypeDescription,
    model: ControlModel,
    number: u16,
    selection: Option<Vec<u8>>,
    outstanding: bool,
    origin: Option<(u8, Vec<u8>)>,
    termination: Option<CommandTermination>,
    active_key: Option<Vec<u8>>,
    scheduled: bool,
    transferred: bool,
}
impl ControlContinuation {
    /// Whether selection or a command outcome remains unresolved.
    pub fn pending(&self) -> bool {
        self.selection.is_some() || self.outstanding
    }
}
#[cfg(feature = "std")]
impl<'a, S: ByteStream> BlockingIedClient<'a, S> {
    /// Resume exactly one move-only continuation on its original association.
    /// # Errors
    /// Wrong client or no suspended command. No network request is issued.
    pub fn resume_control<'s>(
        &'s mut self,
        state: ControlContinuation,
    ) -> Result<ControlClient<'s, 'a, S>, IedError<S::Error>> {
        if state.transferred
            || !self.client.control_suspended
            || !crate::ied::ClientIdentity::ptr_eq(&state.identity, &self.client.control_identity)
        {
            return Err(IedError::Invalid(
                "control continuation belongs to another lifecycle",
            ));
        }
        self.client.control_suspended = false;
        Ok(ControlClient {
            client: self,
            reference: state.reference,
            oper: state.oper,
            schema: state.schema,
            model: state.model,
            number: state.number,
            selection: state.selection,
            outstanding: state.outstanding,
            origin: state.origin,
            termination: state.termination,
            active_key: state.active_key,
            scheduled: state.scheduled,
        })
    }

    /// Open a control object by reading ctlModel and Oper type metadata from the peer.
    /// # Errors
    /// Invalid reference, status-only/unknown model, unsupported schema or request failure.
    pub fn control<'s>(
        &'s mut self,
        reference: &str,
        context: OperationContext<'_>,
    ) -> Result<ControlClient<'s, 'a, S>, IedError<S::Error>> {
        let mut lookup = self
            .client
            .begin_control_open(reference, context.deadline_ms())?;
        loop {
            match lookup.poll(self.client, context, context.now_ms())? {
                ControlOpenEvent::WouldBlock => std::thread::sleep(Duration::from_millis(1)),
                ControlOpenEvent::Progress => {}
                ControlOpenEvent::InformationReport(report) => {
                    let Some(handler) = &mut self.reports else {
                        lookup.abandon(self.client).map_err(IedError::Invalid)?;
                        return Err(IedError::Invalid("report handler required"));
                    };
                    handler(report);
                }
                ControlOpenEvent::Complete(state) => return self.resume_control(state),
            }
        }
    }
}
#[cfg(feature = "std")]
impl<S: ByteStream> ControlClient<'_, '_, S> {
    /// Suspend without replay or implicit Cancel. Resume on the same client before consuming reports.
    /// Scheduled controls retain exact selection/value/origin/number and pending termination.
    pub fn suspend(mut self) -> ControlContinuation {
        let state = self.copy_session();
        self.client.client.control_suspended = true;
        self.selection = None;
        self.outstanding = false;
        state
    }
    fn copy_session(&self) -> ControlContinuation {
        ControlContinuation {
            identity: self.client.client.control_identity.clone(),
            reference: self.reference.clone(),
            oper: self.oper.clone(),
            schema: self.schema.clone(),
            model: self.model,
            number: self.number,
            selection: self.selection.clone(),
            outstanding: self.outstanding,
            origin: self.origin.clone(),
            termination: self.termination,
            active_key: self.active_key.clone(),
            scheduled: self.scheduled,
            transferred: false,
        }
    }
    /// True while a selection or command outcome remains unresolved.
    pub fn pending(&self) -> bool {
        self.selection.is_some() || self.outstanding
    }

    /// Peer-advertised model, fixed for this handle.
    pub fn model(&self) -> ControlModel {
        self.model
    }
    /// Most recent correlated termination, including LastApplError received before rejection.
    pub fn termination(&self) -> Option<CommandTermination> {
        self.termination
    }
    /// Release a normal-security scheduled operation after the application reconciles its outcome.
    /// The protocol provides no enhanced termination for this model; this sends no wire request.
    /// # Errors
    /// No normal-security scheduled operation is pending.
    pub fn acknowledge_scheduled_outcome(&mut self) -> Result<(), IedError<S::Error>> {
        if self.model.enhanced() || !self.outstanding || !self.scheduled {
            return Err(IedError::Invalid("no normal scheduled operation pending"));
        }
        self.complete();
        Ok(())
    }
    fn complete(&mut self) {
        self.outstanding = false;
        self.active_key = None;
        self.scheduled = false;
        self.number += 1;
        self.client.client.control_number = self.number;
    }
    /// Poll the same explicit Select as the caller-driven API until acknowledged.
    /// # Errors
    /// Wrong model/state, changed parameters, peer rejection or stop. Never replayed.
    pub fn select(
        &mut self,
        command: &ControlCommand<'_>,
        context: OperationContext<'_>,
    ) -> Result<(), IedError<S::Error>> {
        self.drive_step(ControlAction::Select, Some(command), context)
            .map(|_| ())
    }
    /// Await Oper acknowledgement; enhanced/scheduled outcome stays pending.
    /// # Errors
    /// Wrong state, changed parameters, peer rejection or uncertain remote outcome.
    pub fn operate(
        &mut self,
        command: &ControlCommand<'_>,
        context: OperationContext<'_>,
    ) -> Result<(), IedError<S::Error>> {
        self.drive_step(ControlAction::Operate, Some(command), context)
            .map(|_| ())
    }
    /// Explicit matching Cancel, without replay or implicit cleanup.
    /// # Errors
    /// Missing state, changed parameters, unsupported metadata, rejection or stop.
    pub fn cancel(
        &mut self,
        command: &ControlCommand<'_>,
        context: OperationContext<'_>,
    ) -> Result<(), IedError<S::Error>> {
        self.drive_step(ControlAction::Cancel, Some(command), context)
            .map(|_| ())
    }
    /// Wait for matching enhanced termination, forwarding unrelated reports.
    /// # Errors
    /// No pending enhanced command, missing handler, unexpected event or stop.
    pub fn wait_termination(
        &mut self,
        context: OperationContext<'_>,
    ) -> Result<CommandTermination, IedError<S::Error>> {
        self.drive_step(ControlAction::WaitTermination, None, context)?
            .ok_or(IedError::Invalid("missing enhanced termination"))
    }
    fn drive_step(
        &mut self,
        action: ControlAction,
        command: Option<&ControlCommand<'_>>,
        context: OperationContext<'_>,
    ) -> Result<Option<CommandTermination>, IedError<S::Error>> {
        let mut session = self.copy_session();
        self.client.client.control_suspended = true;
        let mut step =
            match session.begin_step(self.client.client, action, command, context.deadline_ms()) {
                Ok(step) => step,
                Err(error) => {
                    self.client.client.control_suspended = false;
                    return Err(error);
                }
            };
        loop {
            let event = match step.poll(self.client.client, context, context.now_ms()) {
                Ok(event) => event,
                Err(error) => {
                    self.termination = step.termination();
                    self.client.client.control_suspended = false;
                    return Err(error);
                }
            };
            match event {
                ControlStepEvent::WouldBlock => std::thread::sleep(Duration::from_millis(1)),
                ControlStepEvent::Progress => {}
                ControlStepEvent::InformationReport(report) => {
                    let Some(handler) = &mut self.client.reports else {
                        step.abandon(self.client.client)
                            .map_err(IedError::Invalid)?;
                        self.client.client.control_suspended = false;
                        return Err(IedError::Invalid("unrelated report needs handler"));
                    };
                    handler(report);
                }
                ControlStepEvent::Complete {
                    session,
                    termination,
                } => {
                    self.number = session.number;
                    self.selection = session.selection;
                    self.outstanding = session.outstanding;
                    self.origin = session.origin;
                    self.termination = session.termination;
                    self.active_key = session.active_key;
                    self.scheduled = session.scheduled;
                    self.client.client.control_suspended = false;
                    return Ok(termination);
                }
            }
        }
    }
}
#[cfg(feature = "std")]
impl<S: ByteStream> Drop for ControlClient<'_, '_, S> {
    fn drop(&mut self) {
        if self.outstanding || self.selection.is_some() {
            self.client.client.disconnect();
        }
    }
}

fn termination_report(
    oper: &DataReference,
    schema: &TypeDescription,
    origin: Option<&(u8, Vec<u8>)>,
    number: u16,
    report: &OwnedInformationReport,
) -> Result<Option<CommandTermination>, &'static str> {
    let Some(((category, identifier), number)) = origin.zip(u8::try_from(number).ok()) else {
        return Ok(None);
    };
    let Ok(binding) = crate::caller_ied::control::CallerTerminationBinding::new(
        oper.object_name(),
        crate::variable_access::type_description::BorrowedType::from_owned(schema),
        ControlOrigin {
            category: *category,
            identifier,
        },
        number,
        TypeLimits::default(),
        crate::data::DataLimits::default(),
    ) else {
        return Ok(None);
    };
    binding.correlate(report.as_core()).map_err(|error| {
        if matches!(
            error,
            crate::caller_ied::control::CallerControlError::TerminationConflict
        ) {
            "conflicting control termination"
        } else {
            "invalid control termination report"
        }
    })
}
