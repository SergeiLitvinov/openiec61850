//! Bounded multi-reference metadata retention on the original edit association.
use super::{
    BorrowedAlternateAccess, BorrowedData, BorrowedType, ByteStream, CallerIedClientError,
    CallerMmsPollError, CallerMmsPollTurn, CallerSettingEngineeringBinding,
    CallerSettingGroupPhase, CallerSettingGroupSession, CallerSettingGroupSessionError,
    CallerSettingMetadataLimits, CallerSettingValueBinding, CallerSettingValueClass,
    MmsResponseLimits, OperationContext, decode_response_borrowed,
};

/// One immutable SG/SE address and its application-owned metadata region.
/// The region is private while a snapshot borrows the slots; no schema is exposed
/// until every response has passed validation. Release the snapshot before reuse.
pub struct CallerSettingMetadataSlot<'v, 'b> {
    reference: &'v str,
    class: CallerSettingValueClass,
    storage: &'b mut [u8],
    length: usize,
}
impl<'v, 'b> CallerSettingMetadataSlot<'v, 'b> {
    /// Reserve a complete metadata response region for this exact root/class.
    pub fn new(reference: &'v str, class: CallerSettingValueClass, storage: &'b mut [u8]) -> Self {
        Self {
            reference,
            class,
            storage,
            length: 0,
        }
    }
}

/// Sequential metadata capture and checked values, exclusively bound to one session.
/// Publication is local all-or-nothing, not a remote atomic model snapshot. The caller
/// must arrange engineering quiescence and explicitly refresh after reconfiguration.
/// Generation is an application label, not a server version or permission token.
/// No Drop implementation performs I/O, releases ownership or cancels a pending request.
pub struct CallerSettingMetadataSnapshot<'q, 'a, 'v, 'b, 's, 'p, 'm, 'o, 'r> {
    session: &'q mut CallerSettingGroupSession<'s, 'p, 'm, 'o, 'r>,
    slots: &'a mut [CallerSettingMetadataSlot<'v, 'b>],
    limits: CallerSettingMetadataLimits,
    generation: u64,
    cursor: usize,
    published: bool,
    active: usize,
    reading: bool,
    selection: Option<BorrowedAlternateAccess<'v>>,
}

impl<'s, 'p, 'm, 'o, 'r> CallerSettingGroupSession<'s, 'p, 'm, 'o, 'r> {
    /// Capture all root schemas on this edit association, one original request at a time.
    /// `max_entries` bounds duplicate checking and discovery work. `max_retained_bytes`
    /// bounds reserved bytes (sum of min(region capacity, per-PDU limit)), checked before
    /// admission. References/classes and regions cannot be replaced while borrowed.
    /// # Errors
    /// State/deadline, empty/duplicate/cross-domain entries, quotas or request admission.
    #[allow(
        clippy::too_many_arguments,
        reason = "Explicit caller regions and independent aggregate quotas"
    )]
    pub fn begin_metadata_snapshot<'q, 'a, 'v, 'b, E>(
        &'q mut self,
        now: u64,
        slots: &'a mut [CallerSettingMetadataSlot<'v, 'b>],
        limits: CallerSettingMetadataLimits,
        max_entries: usize,
        max_retained_bytes: usize,
        generation: u64,
    ) -> Result<
        CallerSettingMetadataSnapshot<'q, 'a, 'v, 'b, 's, 'p, 'm, 'o, 'r>,
        CallerSettingGroupSessionError<E>,
    > {
        if self.phase() != CallerSettingGroupPhase::Editing {
            return Err(CallerSettingGroupSessionError::State);
        }
        self.live::<E>(now)?;
        if slots.is_empty() || slots.len() > max_entries || limits.max_pdu_bytes == 0 {
            return Err(CallerSettingGroupSessionError::MetadataCapacity);
        }
        let mut reserved = 0usize;
        for (index, slot) in slots.iter().enumerate() {
            self.same_domain(slot.reference)?;
            let required = crate::data_reference::CallerDataReference::required_item_bytes(
                slot.reference,
                self.client.limits.max_identifier_length,
            )
            .map_err(|error| {
                CallerSettingGroupSessionError::Client(CallerIedClientError::Reference(
                    error.into(),
                ))
            })?;
            if required > self.client.item.len() {
                return Err(CallerSettingGroupSessionError::Client(
                    CallerIedClientError::Reference(
                        crate::data_reference::ReferenceSliceError::BufferTooSmall {
                            required,
                            available: self.client.item.len(),
                        },
                    ),
                ));
            }
            if slot.storage.is_empty() {
                return Err(CallerSettingGroupSessionError::MetadataCapacity);
            }
            if slots[..index]
                .iter()
                .any(|other| other.reference == slot.reference && other.class == slot.class)
            {
                return Err(CallerSettingGroupSessionError::Value);
            }
            reserved = reserved
                .checked_add(slot.storage.len().min(limits.max_pdu_bytes))
                .filter(|total| *total <= max_retained_bytes)
                .ok_or(CallerSettingGroupSessionError::MetadataCapacity)?;
        }
        let first = &mut slots[0];
        self.begin_value_binding::<E>(now, first.reference, first.class, first.storage, limits)?;
        for slot in slots.iter_mut() {
            slot.length = 0;
        }
        Ok(CallerSettingMetadataSnapshot {
            session: self,
            slots,
            limits,
            generation,
            cursor: 0,
            published: false,
            active: 0,
            reading: false,
            selection: None,
        })
    }

    /// Capture one or more roots under a continuous external engineering lease.
    /// The binding borrows the lease for the original session lifetime, including later
    /// Confirm/Release after the snapshot is dropped. A session cannot replace this binding;
    /// later captures use ordinary begin_metadata_snapshot under the same retained lease.
    /// A valid binding remains attached even if subsequent snapshot quota/admission fails.
    /// Initial invalid evidence
    /// consumes no ID or buffer bytes. Later invalidation fails the original session,
    /// hides all schemas and retains pending ownership/remote uncertainty until abandon.
    /// # Errors
    /// Engineering evidence, ordinary snapshot preflight/admission or invalidation after admission.
    #[allow(
        clippy::too_many_arguments,
        reason = "Explicit caller storage quotas, local generation and external lease"
    )]
    pub fn begin_guarded_metadata_snapshot<'q, 'a, 'v, 'b, E>(
        &'q mut self,
        now: u64,
        slots: &'a mut [CallerSettingMetadataSlot<'v, 'b>],
        limits: CallerSettingMetadataLimits,
        max_entries: usize,
        max_retained_bytes: usize,
        generation: u64,
        engineering: CallerSettingEngineeringBinding<'s>,
    ) -> Result<
        CallerSettingMetadataSnapshot<'q, 'a, 'v, 'b, 's, 'p, 'm, 'o, 'r>,
        CallerSettingGroupSessionError<E>,
    > {
        if !engineering.is_current() {
            return Err(CallerSettingGroupSessionError::Engineering);
        }
        if self.phase() != CallerSettingGroupPhase::Editing
            || self.lifecycle.recovery.pending.is_some()
            || self.engineering.is_some()
        {
            return Err(CallerSettingGroupSessionError::State);
        }
        self.engineering = Some(engineering);
        let mut snapshot = self.begin_metadata_snapshot(
            now,
            slots,
            limits,
            max_entries,
            max_retained_bytes,
            generation,
        )?;
        snapshot.check_engineering()?;
        Ok(snapshot)
    }
}

impl<'v, 's, 'p, 'm, 'o, 'r> CallerSettingMetadataSnapshot<'_, '_, 'v, '_, 's, 'p, 'm, 'o, 'r> {
    fn engineering_current(&self) -> bool {
        self.session.engineering_current()
    }
    fn check_engineering<E>(&mut self) -> Result<(), CallerSettingGroupSessionError<E>> {
        if !self.engineering_current() {
            self.published = false;
            self.session.check_engineering()?;
        }
        Ok(())
    }
    fn binding<E>(
        &mut self,
        index: usize,
    ) -> Result<
        CallerSettingValueBinding<'_, 'v, '_, 's, 'p, 'm, 'o, 'r>,
        CallerSettingGroupSessionError<E>,
    > {
        let slot = self
            .slots
            .get_mut(index)
            .ok_or(CallerSettingGroupSessionError::Value)?;
        Ok(CallerSettingValueBinding {
            session: self.session,
            reference: slot.reference,
            class: slot.class,
            storage: slot.storage,
            limits: self.limits,
            length: slot.length,
            reading: self.reading,
            selection: self.selection,
        })
    }
    /// All schemas have been captured and the original session has not failed.
    pub fn is_ready(&self) -> bool {
        self.published
            && self.session.phase() != CallerSettingGroupPhase::Failed
            && self.engineering_current()
    }
    /// Application-declared generation; it carries no peer freshness guarantee.
    pub const fn generation(&self) -> u64 {
        self.generation
    }
    /// Number of immutable reference/class entries.
    pub fn len(&self) -> usize {
        self.slots.len()
    }
    /// Whether this snapshot contains no entries (construction rejects empty slices).
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }
    /// Original operation ownership, write budget and remote uncertainty.
    pub const fn recovery(&self) -> super::super::CallerSettingGroupRecovery {
        self.session.lifecycle.recovery()
    }
    /// Published root schema; its borrow prevents refresh or receive operations.
    /// ```compile_fail
    /// use openiec61850_mms::{caller_ied::settings::CallerSettingMetadataSnapshot,
    ///     variable_access::type_description::BorrowedType};
    /// fn detach<'a>(snapshot: &CallerSettingMetadataSnapshot<'_, '_, '_, '_, '_, '_, '_, '_, '_>)
    ///     -> BorrowedType<'a> {
    ///     snapshot.root_schema(0).unwrap()
    /// }
    /// ```
    /// # Errors
    /// Incomplete/failed capture, invalid index or retained metadata invariant failure.
    pub fn root_schema(
        &self,
        index: usize,
    ) -> Result<BorrowedType<'_>, CallerSettingGroupSessionError<core::convert::Infallible>> {
        if !self.is_ready() {
            return Err(CallerSettingGroupSessionError::State);
        }
        let slot = self
            .slots
            .get(index)
            .ok_or(CallerSettingGroupSessionError::Value)?;
        decode_response_borrowed(&slot.storage[..slot.length], self.limits.types)
            .map(|(_, attributes)| attributes.description)
            .map_err(|_| CallerSettingGroupSessionError::Value)
    }
    /// One original transport turn. Inspect DATA before receive storage reuse.
    /// # Errors
    /// Original transport/checkpoint failure.
    pub fn poll_next<S: ByteStream>(
        &mut self,
        stream: &mut S,
        context: OperationContext<'_>,
    ) -> Result<CallerMmsPollTurn<'_>, CallerMmsPollError<S::Error>> {
        if self.check_engineering::<S::Error>().is_err() {
            return Err(CallerMmsPollError::Protocol(
                crate::runner::TypedMmsClientError::Runner(
                    crate::runner::BorrowedMmsRunnerError::UnexpectedState,
                ),
            ));
        }
        self.session.poll_next(stream, context)
    }
    /// Route interleaved reports without advancing discovery or value operations.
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
    /// Retain the next original response and queue the following root. Only the final
    /// successful response publishes the set. Partial retained bytes remain unpublished.
    /// # Errors
    /// State/deadline, original metadata validation/capacity or next request admission.
    pub fn accept_metadata<E>(
        &mut self,
        now: u64,
        limits: MmsResponseLimits,
    ) -> Result<bool, CallerSettingGroupSessionError<E>> {
        self.check_engineering()?;
        if self.published || self.cursor >= self.slots.len() {
            return Err(CallerSettingGroupSessionError::State);
        }
        let index = self.cursor;
        let length = {
            let mut binding = self.binding(index)?;
            binding.accept_metadata::<E>(now, limits)?;
            binding.retained_bytes()
        };
        self.check_engineering()?;
        self.slots[index].length = length;
        self.cursor += 1;
        if self.cursor == self.slots.len() {
            self.published = true;
            return Ok(true);
        }
        let next = &mut self.slots[self.cursor];
        if let Err(error) = self.session.begin_value_binding::<E>(
            now,
            next.reference,
            next.class,
            next.storage,
            self.limits,
        ) {
            self.session.lifecycle.recovery.phase = CallerSettingGroupPhase::Failed;
            return Err(error);
        }
        Ok(false)
    }
    /// Explicitly hide all previous schemas and restart under a new application generation.
    /// Caller must establish quiescence externally. Refused admission preserves publication;
    /// successful admission hides old schemas until every refreshed response is accepted.
    /// # Errors
    /// Incomplete/failed capture, non-increasing generation or original admission failure.
    pub fn refresh<E>(
        &mut self,
        now: u64,
        generation: u64,
    ) -> Result<(), CallerSettingGroupSessionError<E>> {
        self.check_engineering()?;
        if !self.is_ready() || generation <= self.generation {
            return Err(CallerSettingGroupSessionError::State);
        }
        let first = &mut self.slots[0];
        self.session.begin_value_binding::<E>(
            now,
            first.reference,
            first.class,
            first.storage,
            self.limits,
        )?;
        for slot in self.slots.iter_mut() {
            slot.length = 0;
        }
        self.generation = generation;
        self.cursor = 0;
        self.published = false;
        self.reading = false;
        self.selection = None;
        self.check_engineering()?;
        Ok(())
    }
    /// Read one entry with immutable reference/class and retained selected-schema checking.
    /// # Errors
    /// Snapshot incomplete, invalid index/selection or original read admission failure.
    pub fn begin_read<E>(
        &mut self,
        now: u64,
        index: usize,
        selection: Option<BorrowedAlternateAccess<'v>>,
    ) -> Result<u32, CallerSettingGroupSessionError<E>> {
        self.check_engineering()?;
        if !self.is_ready() {
            return Err(CallerSettingGroupSessionError::State);
        }
        let id = self.binding(index)?.begin_read(now, selection)?;
        self.active = index;
        self.reading = true;
        self.selection = selection;
        self.check_engineering()?;
        Ok(id)
    }
    /// Check against the exact entry/selection of the admitted Read before visiting DATA.
    /// # Errors
    /// Original read or selected-schema validation failure.
    pub fn accept_read<E, R>(
        &mut self,
        now: u64,
        limits: MmsResponseLimits,
        inspect: impl for<'d> FnOnce(BorrowedData<'d>) -> R,
    ) -> Result<R, CallerSettingGroupSessionError<E>> {
        self.check_engineering()?;
        if !self.reading {
            return Err(CallerSettingGroupSessionError::State);
        }
        let result = self.binding(self.active)?.accept_read(now, limits, inspect);
        if self.session.phase() != CallerSettingGroupPhase::Reading {
            self.reading = false;
            self.selection = None;
        }
        self.check_engineering()?;
        result
    }
    /// Validate and stage one SE entry using the shared original-session write budget.
    /// # Errors
    /// Incomplete snapshot, invalid index, SG read-only or selected-value/admission failure.
    pub fn begin_stage<E>(
        &mut self,
        now: u64,
        index: usize,
        selection: Option<BorrowedAlternateAccess<'_>>,
        value: BorrowedData<'_>,
    ) -> Result<u32, CallerSettingGroupSessionError<E>> {
        self.check_engineering()?;
        if !self.is_ready() {
            return Err(CallerSettingGroupSessionError::State);
        }
        let id = self.binding(index)?.begin_stage(now, selection, value)?;
        self.check_engineering()?;
        Ok(id)
    }
    /// Accept the original admitted SE Write, with unchanged deadline/correlation rules.
    /// # Errors
    /// Original write acceptance failure.
    pub fn accept_stage<E>(
        &mut self,
        now: u64,
        limits: MmsResponseLimits,
    ) -> Result<CallerSettingGroupPhase, CallerSettingGroupSessionError<E>> {
        self.check_engineering()?;
        if self.session.phase() != CallerSettingGroupPhase::Writing {
            return Err(CallerSettingGroupSessionError::State);
        }
        let result = self.session.accept_response(now, limits);
        self.check_engineering()?;
        result
    }
    /// Explicit local cancellation; does not claim remote release or rollback.
    /// # Errors
    /// Original cancellation failure.
    pub fn abandon<E>(&mut self) -> Result<(), CallerSettingGroupSessionError<E>> {
        self.session.abandon()
    }
}
