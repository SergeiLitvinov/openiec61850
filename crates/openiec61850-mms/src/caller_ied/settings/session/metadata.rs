//! Exclusive original-session metadata retention and selected SG/SE operations.
mod engineering;
mod snapshot;
use super::{
    BorrowedAlternateAccess, BorrowedData, BorrowedMmsResponseValue, ByteStream,
    CallerIedClientError, CallerMmsPollError, CallerMmsPollTurn, CallerSettingGroupPhase,
    CallerSettingGroupSession, CallerSettingGroupSessionError, CallerSettingValueClass,
    MmsResponseLimits, OperationContext,
};
use crate::{
    data::DataLimits,
    variable_access::{
        VariableAccessLimits,
        type_description::{BorrowedType, TypeLimits, decode_response_borrowed},
    },
};
pub use engineering::*;
pub use snapshot::*;

/// Explicit root-schema, selected-value and retention quotas; no allocator is installed.
#[derive(Clone, Copy, Debug)]
pub struct CallerSettingMetadataLimits {
    /// Complete root type and metadata response decoding limits.
    pub types: TypeLimits,
    /// Complete selected Data tree/encoded size limits.
    pub data: DataLimits,
    /// Complete AlternateAccess path/branch quotas.
    pub access: VariableAccessLimits,
    /// Maximum retained complete metadata PDU bytes, independently of buffer capacity.
    pub max_pdu_bytes: usize,
}

/// A root metadata query and subsequent operations bound to one original edit session.
/// Reference/class cannot be replaced. Metadata is retained independently of receive
/// storage; every selected Read/Write uses the shared root-type checker. Exclusive
/// borrowing prevents silently moving this binding to another association or edit group.
/// Remote reconfiguration/reservation expiry can still invalidate the observation:
/// discard this binding and explicitly query again under an application quiescence policy.
/// Dropping or recovering storage performs no cancellation, cleanup or I/O. If a request
/// is pending, use abandon before dropping, or recover and abandon the original session.
pub struct CallerSettingValueBinding<'q, 'v, 'b, 's, 'p, 'm, 'o, 'r> {
    session: &'q mut CallerSettingGroupSession<'s, 'p, 'm, 'o, 'r>,
    reference: &'v str,
    class: CallerSettingValueClass,
    storage: &'b mut [u8],
    limits: CallerSettingMetadataLimits,
    length: usize,
    reading: bool,
    selection: Option<BorrowedAlternateAccess<'v>>,
}

impl<'s, 'p, 'm, 'o, 'r> CallerSettingGroupSession<'s, 'p, 'm, 'o, 'r> {
    /// Query root SG/SE metadata and reserve exclusive session provenance for later values.
    /// The destination stays untouched until the complete original response passes all
    /// schema/size/correlation checks. No write budget is consumed by metadata discovery.
    /// # Errors
    /// State, same-domain/deadline, zero retention budget/storage or request admission.
    pub fn begin_value_binding<'q, 'v, 'b, E>(
        &'q mut self,
        now: u64,
        reference: &'v str,
        class: CallerSettingValueClass,
        storage: &'b mut [u8],
        limits: CallerSettingMetadataLimits,
    ) -> Result<
        CallerSettingValueBinding<'q, 'v, 'b, 's, 'p, 'm, 'o, 'r>,
        CallerSettingGroupSessionError<E>,
    > {
        if self.phase() != CallerSettingGroupPhase::Editing {
            return Err(CallerSettingGroupSessionError::State);
        }
        self.live(now)?;
        self.same_domain(reference)?;
        if storage.is_empty() || limits.max_pdu_bytes == 0 {
            return Err(CallerSettingGroupSessionError::MetadataCapacity);
        }
        let id = self
            .client
            .value_attributes(reference, class.constraint(), limits.types, self.deadline)
            .map_err(CallerSettingGroupSessionError::Client)?;
        self.lifecycle
            .admitted(super::CallerSettingGroupStep::Describe, id)?;
        Ok(CallerSettingValueBinding {
            session: self,
            reference,
            class,
            storage,
            limits,
            length: 0,
            reading: false,
            selection: None,
        })
    }
}

impl<'v> CallerSettingValueBinding<'_, 'v, '_, '_, '_, '_, '_, '_> {
    /// Immutable root address used by the metadata and every subsequent value request.
    pub const fn reference(&self) -> &str {
        self.reference
    }
    /// Observed SG versus SE class; SG bindings cannot stage SE writes.
    pub const fn class(&self) -> CallerSettingValueClass {
        self.class
    }
    /// Current original-session recovery flags, pending ownership and admitted write count.
    pub const fn recovery(&self) -> super::CallerSettingGroupRecovery {
        self.session.lifecycle.recovery()
    }
    /// Complete retained metadata bytes; zero means no schema has been published.
    pub const fn retained_bytes(&self) -> usize {
        self.length
    }
    /// Borrow the validated immutable root schema. The view cannot outlive this binding.
    /// ```compile_fail
    /// use openiec61850_mms::{caller_ied::settings::CallerSettingValueBinding,
    ///     variable_access::type_description::BorrowedType};
    /// fn detach<'a>(binding: &CallerSettingValueBinding<'_, '_, '_, '_, '_, '_, '_, '_>)
    ///     -> BorrowedType<'a> {
    ///     binding.root_schema().unwrap()
    /// }
    /// ```
    /// # Errors
    /// Query incomplete or internal retained metadata invariant violation.
    pub fn root_schema(
        &self,
    ) -> Result<BorrowedType<'_>, CallerSettingGroupSessionError<core::convert::Infallible>> {
        self.schema()
    }
    fn schema<E>(&self) -> Result<BorrowedType<'_>, CallerSettingGroupSessionError<E>> {
        if self.session.engineering.is_some()
            && self.session.phase() == CallerSettingGroupPhase::Failed
        {
            return Err(CallerSettingGroupSessionError::State);
        }
        if !self.session.engineering_current() {
            return Err(CallerSettingGroupSessionError::Engineering);
        }
        if self.length == 0 {
            return Err(CallerSettingGroupSessionError::State);
        }
        decode_response_borrowed(&self.storage[..self.length], self.limits.types)
            .map(|(_, attributes)| attributes.description)
            .map_err(|_| CallerSettingGroupSessionError::Value)
    }
    /// One original bounded transport turn. Inspect/route DATA before receive reuse.
    /// # Errors
    /// Original transport/checkpoint error; recovery remains explicit.
    pub fn poll_next<S: ByteStream>(
        &mut self,
        stream: &mut S,
        context: OperationContext<'_>,
    ) -> Result<CallerMmsPollTurn<'_>, CallerMmsPollError<S::Error>> {
        self.session.poll_next(stream, context)
    }
    /// Route reports without retiring or advancing metadata/value operations.
    /// # Errors
    /// Original DATA/router/backpressure failure.
    pub fn accept_reports<E>(
        &self,
        epoch: u64,
        router: &mut crate::caller_ied::report::CallerReportRouter<'_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<crate::caller_ied::report::CallerReportRoute, CallerIedClientError<E>> {
        self.session.accept_reports(epoch, router)
    }
    /// Route interleaved original-client reports with a fixed partial-assembly deadline.
    /// Service IDs, group deadlines and recovery ownership remain unchanged. Failed
    /// admission retains the packet for explicit handling; no polling or I/O is performed.
    /// Epoch/binding provenance remains an application responsibility.
    /// # Errors
    /// Original DATA/session admission, selected queue pressure, clock or deadline failure.
    pub fn accept_reports_with_deadline<E>(
        &self,
        epoch: u64,
        router: &mut crate::caller_ied::report::CallerReportRouter<'_, '_, '_, '_, '_, '_, '_>,
        now: u64,
        deadline: u64,
    ) -> Result<crate::caller_ied::report::CallerReportRoute, CallerIedClientError<E>> {
        self.session
            .accept_reports_with_deadline(epoch, router, now, deadline)
    }
    /// Accept and retain one exact original root schema; publication is all-or-nothing.
    /// # Errors
    /// State/deadline, malformed/negative/correlation/type quota or whole-PDU capacity.
    pub fn accept_metadata<E>(
        &mut self,
        now: u64,
        mut limits: MmsResponseLimits,
    ) -> Result<(), CallerSettingGroupSessionError<E>> {
        self.session.check_engineering()?;
        if self.length != 0 || self.session.phase() != CallerSettingGroupPhase::Describing {
            return Err(CallerSettingGroupSessionError::State);
        }
        let id = self
            .session
            .lifecycle
            .recovery
            .pending
            .ok_or(CallerSettingGroupSessionError::State)?;
        if now >= self.session.deadline {
            self.session.abandon::<E>()?;
            return Err(CallerSettingGroupSessionError::Deadline);
        }
        limits.types = self.limits.types;
        let outcome = (|| {
            let length = self
                .session
                .client
                .client
                .received_payload::<E>()
                .map_err(|e| CallerSettingGroupSessionError::Client(CallerIedClientError::Mms(e)))?
                .len();
            let response = self
                .session
                .client
                .accept_response(now, limits)
                .map_err(|e| {
                    CallerSettingGroupSessionError::Client(CallerIedClientError::Mms(e))
                })?;
            if response.invoke_id != id {
                return Err(CallerSettingGroupSessionError::Response);
            }
            match response.value {
                BorrowedMmsResponseValue::VariableAccessAttributes(_) => {}
                BorrowedMmsResponseValue::Negative(_) => {
                    return Err(CallerSettingGroupSessionError::Negative);
                }
                _ => return Err(CallerSettingGroupSessionError::Response),
            }
            if length > self.storage.len() || length > self.limits.max_pdu_bytes {
                return Err(CallerSettingGroupSessionError::MetadataCapacity);
            }
            Ok(length)
        })();
        if self.session.client.mms().pending_operation(id).is_none() {
            self.session.lifecycle.recovery.pending = None;
        }
        self.session.check_engineering()?;
        let length = match outcome {
            Ok(length) => length,
            Err(error) => {
                self.session.lifecycle.recovery.phase = CallerSettingGroupPhase::Failed;
                return Err(error);
            }
        };
        let payload = self
            .session
            .client
            .client
            .received_payload::<E>()
            .map_err(|e| CallerSettingGroupSessionError::Client(CallerIedClientError::Mms(e)))?;
        self.storage[..length].copy_from_slice(payload);
        self.length = length;
        self.session.lifecycle.recovery.phase = CallerSettingGroupPhase::Editing;
        Ok(())
    }
    /// Queue a selected Read at the bound address/class. The exact selection is retained
    /// until acceptance; later caller arguments cannot replace its validation provenance.
    /// # Errors
    /// Metadata incomplete, invalid selection/quota or original read admission failure.
    pub fn begin_read<E>(
        &mut self,
        now: u64,
        selection: Option<BorrowedAlternateAccess<'v>>,
    ) -> Result<u32, CallerSettingGroupSessionError<E>> {
        if self.session.phase() != CallerSettingGroupPhase::Editing {
            return Err(CallerSettingGroupSessionError::State);
        }
        self.session.live::<E>(now)?;
        self.schema::<E>()?;
        if let Some(access) = selection {
            access
                .validate(self.limits.access)
                .map_err(|_| CallerSettingGroupSessionError::Value)?;
        }
        let id = self
            .session
            .begin_read(now, self.reference, self.class, selection)?;
        self.reading = true;
        self.selection = selection;
        Ok(id)
    }
    /// Check the returned selected Data against retained root metadata before visiting.
    /// The visitor cannot return borrowed receive memory; no projected type is allocated.
    /// # Errors
    /// No bound Read, original read errors or selected shape/precision/whole-tree quotas.
    pub fn accept_read<E, R>(
        &mut self,
        now: u64,
        limits: MmsResponseLimits,
        inspect: impl for<'d> FnOnce(BorrowedData<'d>) -> R,
    ) -> Result<R, CallerSettingGroupSessionError<E>> {
        if !self.reading {
            return Err(CallerSettingGroupSessionError::State);
        }
        let (_, attributes) =
            decode_response_borrowed(&self.storage[..self.length], self.limits.types)
                .map_err(|_| CallerSettingGroupSessionError::Value)?;
        let root = attributes.description;
        let selection = self.selection;
        let profile = self.limits;
        let result = self.session.accept_read_validated(
            now,
            limits,
            |value| {
                root.check_selected_value(
                    selection,
                    value,
                    profile.types,
                    profile.data,
                    profile.access,
                )
                .unwrap_or(false)
            },
            inspect,
        );
        if self.session.phase() != CallerSettingGroupPhase::Reading {
            self.reading = false;
            self.selection = None;
        }
        result
    }
    /// Validate and queue one selected SE Write at the bound address. Refusal consumes
    /// no ID/write budget and changes no workspace; metadata is not permission to write.
    /// # Errors
    /// SG read-only binding, incomplete metadata, shape/precision/selection/quota or staging error.
    pub fn begin_stage<E>(
        &mut self,
        now: u64,
        selection: Option<BorrowedAlternateAccess<'_>>,
        value: BorrowedData<'_>,
    ) -> Result<u32, CallerSettingGroupSessionError<E>> {
        if self.session.phase() != CallerSettingGroupPhase::Editing {
            return Err(CallerSettingGroupSessionError::State);
        }
        self.session.live::<E>(now)?;
        if self.class != CallerSettingValueClass::Editing {
            return Err(CallerSettingGroupSessionError::State);
        }
        if !self
            .schema::<E>()?
            .check_selected_value(
                selection,
                value,
                self.limits.types,
                self.limits.data,
                self.limits.access,
            )
            .unwrap_or(false)
        {
            return Err(CallerSettingGroupSessionError::Value);
        }
        self.session
            .begin_stage(now, self.reference, selection, value)
    }
    /// Accept only this binding's admitted SE Write using original invoke/deadline checks.
    /// # Errors
    /// State, deadline, peer refusal/negative or original response failure.
    pub fn accept_stage<E>(
        &mut self,
        now: u64,
        limits: MmsResponseLimits,
    ) -> Result<CallerSettingGroupPhase, CallerSettingGroupSessionError<E>> {
        if self.session.phase() != CallerSettingGroupPhase::Writing {
            return Err(CallerSettingGroupSessionError::State);
        }
        self.session.accept_response(now, limits)
    }
    /// Fence the pending original local operation and preserve remote edit uncertainty.
    /// # Errors
    /// Original local cancellation failure leaves pending ownership recoverable.
    pub fn abandon<E>(&mut self) -> Result<(), CallerSettingGroupSessionError<E>> {
        self.session.abandon()
    }
}
impl<'b> CallerSettingValueBinding<'_, '_, 'b, '_, '_, '_, '_, '_> {
    /// Return the entire region, including untouched tail; end exclusive session borrowing.
    /// No pending request is cancelled. Explicitly abandon before releasing an unfinished binding.
    pub fn into_storage(self) -> &'b mut [u8] {
        self.storage
    }
}
