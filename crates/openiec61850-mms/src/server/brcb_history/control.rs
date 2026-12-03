//! Reservation/delivery state retained independently of each transient MMS endpoint.
use super::{
    CallerBrcbHistory, CallerBrcbHistoryCursor, CallerBrcbHistoryDelivery, CallerBrcbHistoryError,
    CallerIedReportEncodeLimits, CallerIedReportHeader, CallerMmsReportAssociation,
    CallerReportMember,
};
use crate::server::{CallerMmsRcbServiceContext, CallerMmsReportCommand};
use crate::{
    caller_ied::rcb::{BrcbAttribute, CallerRcbAttribute},
    data::BorrowedData,
};

/// Explicit stable authenticated principal or application-selected lab peer identity.
/// No principal is inferred from association numbers or generations.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CallerBrcbPrincipal {
    bytes: [u8; 64],
    length: u8,
}

impl core::fmt::Debug for CallerBrcbPrincipal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CallerBrcbPrincipal")
            .finish_non_exhaustive()
    }
}
impl CallerBrcbPrincipal {
    /// Copy a nonempty identity of at most 64 octets.
    /// # Errors
    /// Empty/oversized identity.
    pub fn new(bytes: &[u8]) -> Result<Self, CallerBrcbHistoryError> {
        if bytes.is_empty() || bytes.len() > 64 {
            return Err(CallerBrcbHistoryError::Owner);
        }
        let mut result = Self {
            bytes: [0; 64],
            length: u8::try_from(bytes.len()).map_err(|_| CallerBrcbHistoryError::Owner)?,
        };
        result.bytes[..bytes.len()].copy_from_slice(bytes);
        Ok(result)
    }
    fn bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.length)]
    }
}
#[derive(Clone, Copy, Debug)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "Independent wire enable/connection state and two atomic transaction effects"
)]
pub(crate) struct Control {
    principal: Option<CallerBrcbPrincipal>,
    association: Option<CallerMmsReportAssociation>,
    connected: bool,
    enabled: bool,
    enable_generation: u64,
    reservation: i16,
    expires: Option<u64>,
    last_now: Option<u64>,
    cursor: Option<CallerBrcbHistoryCursor>,
    entry: [u8; 8],
    time: [u8; 6],
    purge: bool,
    release: bool,
}
impl Control {
    fn fresh() -> Self {
        Self {
            principal: None,
            association: None,
            connected: false,
            enabled: false,
            enable_generation: 0,
            reservation: 0,
            expires: None,
            last_now: None,
            cursor: None,
            entry: [0; 8],
            time: [0; 6],
            purge: false,
            release: false,
        }
    }
    fn observe(&mut self, now: u64) -> Result<(), CallerBrcbHistoryError> {
        if self.last_now.is_some_and(|last| now < last) {
            return Err(CallerBrcbHistoryError::Clock);
        }
        self.last_now = Some(now);
        if self.expires.is_some_and(|deadline| now >= deadline) {
            self.principal = None;
            self.association = None;
            self.expires = None;
            self.reservation = 0;
        }
        Ok(())
    }
}
/// Complete volatile BRCB history and wire reservation/delivery state, retained across sockets.
/// Sampling supplies complete logical snapshots through the existing producer; this object
/// never fetches current model values when replaying an old event.
#[derive(Debug)]
pub struct CallerBrcbReportRuntime<'slots, 'memory> {
    provenance: Option<crate::server::CallerMmsReportProvenance>,
    history: CallerBrcbHistory<'slots, 'memory>,
    control: Control,
}
impl<'slots, 'memory> CallerBrcbReportRuntime<'slots, 'memory> {
    pub(in crate::server) fn delivery_ready(
        &self,
        owner: CallerMmsReportAssociation,
        now: u64,
    ) -> Result<bool, CallerBrcbHistoryError> {
        if !self.control.connected || !self.control.enabled {
            return Ok(false);
        }
        if self.control.association != Some(owner) {
            return Err(CallerBrcbHistoryError::Owner);
        }
        if self.control.last_now.is_some_and(|last| now < last) {
            return Err(CallerBrcbHistoryError::Clock);
        }
        let cursor = self.control.cursor.ok_or(CallerBrcbHistoryError::Owner)?;
        Ok(
            self.history.count != 0
                && self.history.at(self.history.count - 1).serial >= cursor.next,
        )
    }
    pub(in crate::server) fn validate_provenance(
        &self,
        provenance: Option<crate::server::CallerMmsReportProvenance>,
    ) -> Result<(), CallerBrcbHistoryError> {
        if (!self.history.is_empty() || self.provenance.is_some()) && self.provenance != provenance
        {
            return Err(CallerBrcbHistoryError::Provenance);
        }
        Ok(())
    }
    pub(in crate::server) fn append_generated_provenanced(
        &mut self,
        header: CallerIedReportHeader<'_>,
        time: [u8; 6],
        members: &dyn crate::caller_ied::report::encode::GeneratedReportMembers,
        inclusion: &mut [u8],
        provenance: Option<crate::server::CallerMmsReportProvenance>,
    ) -> Result<[u8; 8], CallerBrcbHistoryError> {
        self.validate_provenance(provenance)?;
        let entry = self
            .history
            .append_generated_provenanced(header, time, members, inclusion, provenance)?;
        self.provenance = provenance;
        Ok(entry)
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep original retained owner, sealed source and caller record staging explicit"
    )]
    pub(in crate::server) fn prepare_append_generated<'turn, 'packet>(
        &'turn mut self,
        header: CallerIedReportHeader<'_>,
        time: [u8; 6],
        members: &dyn crate::caller_ied::report::encode::GeneratedReportMembers,
        inclusion: &mut [u8],
        provenance: Option<crate::server::CallerMmsReportProvenance>,
        packet: &'packet mut [u8],
    ) -> Result<
        super::append::PreparedAppend<'turn, 'slots, 'memory, 'packet>,
        CallerBrcbHistoryError,
    > {
        self.validate_provenance(provenance)?;
        super::append::PreparedAppend::prepare(
            &mut self.history,
            &mut self.provenance,
            provenance,
            header,
            time,
            members,
            inclusion,
            packet,
        )
    }
    /// Bind an existing original fixed history with fresh disabled/unreserved control state.
    pub fn new(history: CallerBrcbHistory<'slots, 'memory>) -> Self {
        Self {
            provenance: None,
            history,
            control: Control::fresh(),
        }
    }
    /// Immutable retained original history and capacity/loss observations.
    /// Whether original wire commands enabled delivery on the current connection.
    pub const fn enabled(&self) -> bool {
        self.control.enabled
    }
    /// Immutable retained records and original history/loss observations.
    pub const fn history(&self) -> &CallerBrcbHistory<'slots, 'memory> {
        &self.history
    }
    /// Uniform qualified source of all retained records; None for empty, legacy or mixed epochs.
    /// Use ingress_provenance for the currently admitted capture source and record metadata for
    /// each old event. Engineering never relabels retained records.
    pub fn provenance(&self) -> Option<crate::server::CallerMmsReportProvenance> {
        let first = self.history.retained_record_info(0)?.provenance?;
        (1..self.history.len())
            .all(|index| {
                self.history
                    .retained_record_info(index)
                    .is_some_and(|record| record.provenance == Some(first))
            })
            .then_some(first)
    }
    /// Current explicitly admitted capture source, independent of older retained record epochs.
    /// This observation grants no source/authentication or unchecked reengineering capability.
    pub const fn ingress_provenance(&self) -> Option<crate::server::CallerMmsReportProvenance> {
        self.provenance
    }
    pub(in crate::server) fn prepare_epoch(
        &self,
        old: crate::server::CallerMmsReportProvenance,
        binding: crate::server::CallerMmsRcbBinding<'_>,
        members: usize,
        maximum_members: usize,
    ) -> Result<(), CallerBrcbHistoryError> {
        if self.enabled() {
            return Err(CallerBrcbHistoryError::Owner);
        }
        if maximum_members > self.history.limits.maximum_members {
            return Err(CallerBrcbHistoryError::Members);
        }
        if (!self.history.is_empty() || self.provenance.is_some()) && self.provenance != Some(old) {
            return Err(CallerBrcbHistoryError::Provenance);
        }
        if let Some(record) = self.history.epoch_record() {
            let envelope = super::decode_information_report_borrowed(
                &record.bytes[..record.length],
                self.history.limits.report,
            )?;
            let report = super::CallerIedReport::decode(
                envelope,
                crate::caller_ied::report::ReportClass::Buffered,
                self.history.limits.maximum_members,
            )
            .map_err(|_| CallerBrcbHistoryError::Members)?;
            if report.report_id != binding.report_id
                || report.member_count != members
                || report.data_set.is_some_and(|name| name != binding.data_set)
                || report
                    .configuration_revision
                    .is_some_and(|revision| revision != binding.configuration_revision)
            {
                return Err(CallerBrcbHistoryError::Provenance);
            }
        }
        Ok(())
    }
    pub(in crate::server) fn commit_epoch(
        &mut self,
        proof: crate::server::CallerMmsReportProvenance,
    ) {
        self.provenance = Some(proof);
        self.history.begin_epoch();
    }
    /// Losslessly exchange original history storage; retain reservation, principal, connection,
    /// enabled state, segment cursor and completed EntryID/time checkpoint. See
    /// [`CallerBrcbHistory::relocate`] for the complete byte/ownership and receipt contract.
    /// # Errors
    /// Replacement storage admission; original history and every control field stay unchanged.
    #[allow(
        clippy::mut_mut,
        reason = "Preserve the shared history relocation ownership-swap contract"
    )]
    pub fn relocate_history(
        &mut self,
        replacement: &mut &'slots mut [super::CallerBrcbHistorySlot<'memory>],
    ) -> Result<(), super::CallerBrcbHistoryRelocationError> {
        self.history.relocate(replacement)
    }
    /// Capture a complete event even with reporting disabled or no connected client.
    /// # Errors
    /// The original bounded-history append errors, preserving control and old history on failure.
    pub fn append(
        &mut self,
        header: CallerIedReportHeader<'_>,
        time: &[u8; 6],
        members: &[CallerReportMember<'_>],
        inclusion: &mut [u8],
    ) -> Result<[u8; 8], CallerBrcbHistoryError> {
        self.validate_provenance(None)?;
        let entry = self.history.append(header, time, members, inclusion)?;
        self.provenance = None;
        Ok(entry)
    }
    /// Expire a disconnected timed reservation using application monotonic milliseconds.
    /// # Errors
    /// Clock regression; every retained participant is preserved on refusal.
    pub fn expire(&mut self, now: u64) -> Result<(), CallerBrcbHistoryError> {
        let mut candidate = self.control;
        candidate.observe(now)?;
        self.control = candidate;
        Ok(())
    }
    /// Retire only the exact original connection generation. Preserve buffered data and resume
    /// position; retain the stable owner for ResvTms seconds, forever for -1, or release for zero.
    /// # Errors
    /// Regressing time or reservation-deadline overflow. Stale callbacks are ignored.
    pub fn disconnect(
        &mut self,
        owner: CallerMmsReportAssociation,
        now: u64,
    ) -> Result<bool, CallerBrcbHistoryError> {
        if self.control.association != Some(owner) || !self.control.connected {
            return Ok(false);
        }
        let mut candidate = self.control;
        candidate.observe(now)?;
        candidate.connected = false;
        candidate.enabled = false;
        candidate.expires = if candidate.reservation > 0 {
            Some(
                now.checked_add(
                    u64::try_from(candidate.reservation)
                        .map_err(|_| CallerBrcbHistoryError::Clock)?
                        * 1000,
                )
                .ok_or(CallerBrcbHistoryError::Clock)?,
            )
        } else {
            None
        };
        if candidate.reservation == 0 {
            candidate.principal = None;
            candidate.association = None;
        }
        self.control = candidate;
        Ok(true)
    }
    /// Encode one retained segment for the original active connection, without moving its cursor.
    /// # Errors
    /// Wrong owner/generation, disabled reporting, or original history/encoding refusal.
    pub fn prepare_delivery<'a>(
        &'a self,
        owner: CallerMmsReportAssociation,
        options: [u8; 2],
        members: &mut [CallerReportMember<'a>],
        inclusion: &mut [u8],
        limits: CallerIedReportEncodeLimits,
        output: &mut [u8],
    ) -> Result<Option<CallerBrcbHistoryDelivery>, CallerBrcbHistoryError> {
        if !self.control.connected
            || !self.control.enabled
            || self.control.association != Some(owner)
        {
            return Err(CallerBrcbHistoryError::Owner);
        }
        let cursor = self
            .control
            .cursor
            .as_ref()
            .ok_or(CallerBrcbHistoryError::Owner)?;
        let mut delivery = self
            .history
            .prepare_delivery(cursor, options, members, inclusion, limits, output)?;
        if let Some(receipt) = &mut delivery {
            receipt.enable_generation = Some(self.control.enable_generation);
        }
        Ok(delivery)
    }
    /// Commit the exact original segment after local transport admission. Failed sends retry;
    /// already admitted bytes cannot be revoked. Explicit client EntryID controls replay.
    /// # Errors
    /// Stale generation, evicted original record or already used receipt.
    pub fn commit_delivery(
        &mut self,
        receipt: CallerBrcbHistoryDelivery,
    ) -> Result<(), CallerBrcbHistoryError> {
        if !self.control.connected || !self.control.enabled {
            return Err(CallerBrcbHistoryError::Owner);
        }
        let cursor = self
            .control
            .cursor
            .as_mut()
            .ok_or(CallerBrcbHistoryError::Owner)?;
        if receipt.enable_generation != Some(self.control.enable_generation) {
            return Err(CallerBrcbHistoryError::Stale);
        }
        // A partially admitted logical report is not a completed resume checkpoint.
        // Reconnect restarts that original report at subsequence zero; publishing its
        // EntryID here would allow a reader to skip the undisclosed remaining members.
        if let Some(record) = self.history.commit_segment(cursor, receipt)? {
            self.control.entry = record.serial.to_be_bytes();
            self.control.time = record.time;
        }
        Ok(())
    }
}

pub(crate) trait BufferedAccess: core::fmt::Debug {
    fn validate_disconnect(
        &self,
        owner: CallerMmsReportAssociation,
        now: u64,
    ) -> Result<(), CallerBrcbHistoryError>;
    fn retire(&mut self, owner: CallerMmsReportAssociation, now: u64);
    fn scalar(&self, attribute: BrcbAttribute) -> Result<BorrowedData<'_>, CallerBrcbHistoryError>;
    fn begin(
        &self,
        context: CallerMmsRcbServiceContext,
        principal: CallerBrcbPrincipal,
    ) -> Result<Control, CallerBrcbHistoryError>;
    fn apply(
        &self,
        candidate: &mut Control,
        attribute: CallerRcbAttribute,
        value: BorrowedData<'_>,
    ) -> Result<Option<CallerMmsReportCommand>, CallerBrcbHistoryError>;
    fn commit(&mut self, candidate: Control);
}
impl BufferedAccess for CallerBrcbReportRuntime<'_, '_> {
    fn validate_disconnect(
        &self,
        owner: CallerMmsReportAssociation,
        now: u64,
    ) -> Result<(), CallerBrcbHistoryError> {
        if self.control.association == Some(owner) && self.control.connected {
            let mut candidate = self.control;
            candidate.observe(now)?;
            if candidate.reservation > 0 {
                now.checked_add(
                    u64::try_from(candidate.reservation)
                        .map_err(|_| CallerBrcbHistoryError::Clock)?
                        * 1000,
                )
                .ok_or(CallerBrcbHistoryError::Clock)?;
            }
        }
        Ok(())
    }
    fn retire(&mut self, owner: CallerMmsReportAssociation, now: u64) {
        self.disconnect(owner, now)
            .expect("original history reservation clock preflighted");
    }
    fn scalar(&self, attribute: BrcbAttribute) -> Result<BorrowedData<'_>, CallerBrcbHistoryError> {
        Ok(match attribute {
            BrcbAttribute::EntryId => BorrowedData::OctetString(&self.control.entry),
            BrcbAttribute::TimeOfEntry => BorrowedData::BinaryTime(&self.control.time),
            BrcbAttribute::PurgeBuffer => BorrowedData::Boolean(false),
            BrcbAttribute::ReservationTime => {
                BorrowedData::Integer(i64::from(self.control.reservation))
            }
            BrcbAttribute::Owner => BorrowedData::OctetString(
                self.control
                    .principal
                    .as_ref()
                    .map_or(&[], CallerBrcbPrincipal::bytes),
            ),
            BrcbAttribute::SequenceNumber => BorrowedData::Unsigned(u64::from(
                self.control.cursor.map_or(0, |cursor| cursor.sequence),
            )),
            BrcbAttribute::Common(_) => return Err(CallerBrcbHistoryError::Members),
        })
    }
    fn begin(
        &self,
        context: CallerMmsRcbServiceContext,
        principal: CallerBrcbPrincipal,
    ) -> Result<Control, CallerBrcbHistoryError> {
        let mut candidate = self.control;
        candidate.observe(context.now)?;
        candidate.purge = false;
        candidate.release = false;
        if candidate.principal.is_some_and(|owner| owner != principal)
            || (candidate.connected && candidate.association != Some(context.association))
        {
            return Err(CallerBrcbHistoryError::Owner);
        }
        if let Some(cursor) = candidate.cursor.as_mut()
            && (!candidate.connected || cursor.association != context.association)
        {
            cursor.association = context.association;
            cursor.member = 0;
            cursor.subsequence = 0;
            cursor.sequence = 0;
        }
        candidate.principal = Some(principal);
        candidate.association = Some(context.association);
        candidate.connected = true;
        candidate.expires = None;
        Ok(candidate)
    }
    fn apply(
        &self,
        candidate: &mut Control,
        attribute: CallerRcbAttribute,
        value: BorrowedData<'_>,
    ) -> Result<Option<CallerMmsReportCommand>, CallerBrcbHistoryError> {
        use crate::caller_ied::rcb::UrcbAttribute;
        let CallerRcbAttribute::Buffered(attribute) = attribute else {
            return Err(CallerBrcbHistoryError::Members);
        };
        Ok(match (attribute, value) {
            (BrcbAttribute::EntryId, BorrowedData::OctetString(id)) => {
                candidate.release = false;
                if candidate.enabled {
                    return Err(CallerBrcbHistoryError::Owner);
                }
                let id = <[u8; 8]>::try_from(id).map_err(|_| CallerBrcbHistoryError::EntryId)?;
                if candidate.purge && id != [0; 8] {
                    return Err(CallerBrcbHistoryError::EntryId);
                }
                candidate.cursor = Some(if candidate.purge {
                    self.after_purge(candidate)?
                } else {
                    self.history.cursor(
                        candidate.association.ok_or(CallerBrcbHistoryError::Owner)?,
                        Some(id),
                    )?
                });
                candidate.entry = id;
                candidate.time = if id == [0; 8] {
                    [0; 6]
                } else {
                    self.history
                        .find(u64::from_be_bytes(id))
                        .ok_or(CallerBrcbHistoryError::EntryId)?
                        .time
                };
                Some(CallerMmsReportCommand::Reserve(true))
            }
            (BrcbAttribute::PurgeBuffer, BorrowedData::Boolean(purge)) => {
                candidate.release = false;
                if candidate.enabled {
                    return Err(CallerBrcbHistoryError::Owner);
                }
                if purge {
                    candidate.purge = true;
                    candidate.cursor = Some(self.after_purge(candidate)?);
                    candidate.entry = [0; 8];
                    candidate.time = [0; 6];
                }
                Some(if purge {
                    CallerMmsReportCommand::ClaimAndDiscardBufferedChanges
                } else {
                    CallerMmsReportCommand::Reserve(true)
                })
            }
            (BrcbAttribute::ReservationTime, BorrowedData::Integer(seconds)) => {
                if candidate.enabled {
                    return Err(CallerBrcbHistoryError::Owner);
                }
                candidate.reservation =
                    i16::try_from(seconds).map_err(|_| CallerBrcbHistoryError::Owner)?;
                if seconds < -1 {
                    return Err(CallerBrcbHistoryError::Owner);
                }
                if seconds == 0 {
                    candidate.release = true;
                    Some(CallerMmsReportCommand::ReleaseIfUnowned)
                } else {
                    candidate.release = false;
                    Some(CallerMmsReportCommand::Reserve(true))
                }
            }
            (
                BrcbAttribute::Common(UrcbAttribute::ReportEnabled),
                BorrowedData::Boolean(enabled),
            ) => {
                if enabled && !candidate.enabled {
                    candidate.enable_generation = candidate
                        .enable_generation
                        .checked_add(1)
                        .ok_or(CallerBrcbHistoryError::Exhausted)?;
                }
                if enabled && candidate.cursor.is_none() {
                    candidate.cursor = Some(self.history.cursor(
                        candidate.association.ok_or(CallerBrcbHistoryError::Owner)?,
                        None,
                    )?);
                }
                candidate.enabled = enabled;
                if enabled {
                    candidate.release = false;
                }
                None
            }
            _ => None,
        })
    }
    fn commit(&mut self, mut candidate: Control) {
        if candidate.release {
            candidate.principal = None;
            candidate.association = None;
            candidate.connected = false;
            candidate.release = false;
        }
        if candidate.purge {
            self.history.purge();
            self.provenance = None;
            candidate.purge = false;
        }
        self.control = candidate;
    }
}
impl CallerBrcbReportRuntime<'_, '_> {
    fn after_purge(
        &self,
        candidate: &Control,
    ) -> Result<CallerBrcbHistoryCursor, CallerBrcbHistoryError> {
        Ok(CallerBrcbHistoryCursor {
            association: candidate.association.ok_or(CallerBrcbHistoryError::Owner)?,
            next: self.history.next,
            member: 0,
            subsequence: 0,
            sequence: 0,
            overflow: false,
        })
    }
}

#[cfg(test)]
#[allow(
    clippy::default_trait_access,
    clippy::too_many_lines,
    clippy::wildcard_imports,
    reason = "Keep complete bounded recovery fixtures and original-state assertions together"
)]
mod recovery_tests {
    use super::*;
    use crate::{
        caller_ied::report::*,
        server::*,
        variable_access::{
            BorrowedAccessResult, information_report::decode_information_report_borrowed,
        },
    };
    const OWNER: CallerMmsReportAssociation = CallerMmsReportAssociation {
        id: 1,
        generation: 1,
    };
    fn header() -> CallerIedReportHeader<'static> {
        CallerIedReportHeader {
            report_id: "buffered",
            class: ReportClass::Buffered,
            options: [0x7b, 0x80],
            sequence: Some(0),
            timestamp: None,
            data_set: Some("LD/LLN0$set"),
            buffer_overflow: Some(false),
            entry_id: None,
            configuration_revision: Some(1),
            subsequence: None,
            more_segments: false,
            member_count: 3,
        }
    }
    fn append(history: &mut CallerBrcbReportRuntime<'_, '_>, n: u8) -> [u8; 8] {
        let bytes = [[n; 50]; 3];
        let members = core::array::from_fn::<_, 3, _>(|index| CallerReportMember {
            index,
            reference: None,
            reason: Some(0x40),
            value: BorrowedAccessResult::Success(BorrowedData::OctetString(&bytes[index])),
        });
        history
            .append(header(), &[0, 0, 0, n, 0, 0], &members, &mut [0])
            .unwrap()
    }
    fn segment(
        history: &CallerBrcbReportRuntime<'_, '_>,
        owner: CallerMmsReportAssociation,
    ) -> (CallerBrcbHistoryDelivery, [u8; 170]) {
        let empty = CallerReportMember {
            index: 0,
            reference: None,
            reason: None,
            value: BorrowedAccessResult::Failure(0),
        };
        let mut output = [0; 170];
        let mut limits = CallerIedReportEncodeLimits::default();
        limits.report.max_pdu_size = 170;
        let receipt = history
            .prepare_delivery(
                owner,
                header().options,
                &mut [empty; 3],
                &mut [0],
                limits,
                &mut output,
            )
            .unwrap()
            .unwrap();
        (receipt, output)
    }
    #[test]
    fn reenable_invalidates_pending_delivery_and_checkpoint_uses_retained_record() {
        use crate::caller_ied::rcb::UrcbAttribute;
        let mut bytes = [0; 1024];
        let mut slots = [CallerBrcbHistorySlot::new(&mut bytes)];
        let mut runtime = CallerBrcbReportRuntime::new(
            CallerBrcbHistory::new(&mut slots, 1, Default::default()).unwrap(),
        );
        let entry = append(&mut runtime, 1);
        let context = CallerMmsRcbServiceContext {
            association: OWNER,
            now: 1,
        };
        let principal = CallerBrcbPrincipal::new(b"peer").unwrap();
        let attribute =
            CallerRcbAttribute::Buffered(BrcbAttribute::Common(UrcbAttribute::ReportEnabled));
        let mut candidate = runtime.begin(context, principal).unwrap();
        runtime
            .apply(&mut candidate, attribute, BorrowedData::Boolean(true))
            .unwrap();
        runtime.commit(candidate);
        let (pending, _) = segment(&runtime, OWNER);
        for enabled in [false, true] {
            let mut candidate = runtime.begin(context, principal).unwrap();
            runtime
                .apply(&mut candidate, attribute, BorrowedData::Boolean(enabled))
                .unwrap();
            runtime.commit(candidate);
        }
        assert_eq!(
            runtime.commit_delivery(pending),
            Err(CallerBrcbHistoryError::Stale)
        );
        for index in 0..3 {
            let (mut receipt, _) = segment(&runtime, OWNER);
            receipt.more_segments = index == 2;
            receipt.entry_id = [0xff; 8];
            receipt.time = [0xff; 6];
            runtime.commit_delivery(receipt).unwrap();
            assert_eq!(
                runtime.control.entry,
                if index == 2 { entry } else { [0; 8] }
            );
            assert_eq!(
                runtime.control.time,
                if index == 2 {
                    [0, 0, 0, 1, 0, 0]
                } else {
                    [0; 6]
                }
            );
        }
    }
    #[test]
    fn interrupted_logical_report_restarts_with_completed_checkpoint_and_stale_owner_refusal() {
        for interrupted_after in [1, 2] {
            let mut bytes = [[0; 1024]; 3];
            let mut slots = bytes.each_mut().map(|b| CallerBrcbHistorySlot::new(b));
            let mut runtime = CallerBrcbReportRuntime::new(
                CallerBrcbHistory::new(&mut slots, 1, CallerIedReportEncodeLimits::default())
                    .unwrap(),
            );
            let first = append(&mut runtime, 1);
            let second = append(&mut runtime, 2);
            runtime.control.connected = true;
            runtime.control.enabled = true;
            runtime.control.reservation = 60;
            runtime.control.principal = Some(CallerBrcbPrincipal::new(b"peer").unwrap());
            runtime.control.association = Some(OWNER);
            runtime.control.cursor = Some(runtime.history.cursor(OWNER, None).unwrap());
            for _ in 0..3 {
                let (receipt, _) = segment(&runtime, OWNER);
                runtime.commit_delivery(receipt).unwrap();
            }
            assert_eq!(runtime.control.entry, first);
            let mut old = None;
            for _ in 0..interrupted_after {
                let (receipt, _) = segment(&runtime, OWNER);
                old = Some(receipt);
                runtime.commit_delivery(receipt).unwrap();
                assert_eq!(runtime.control.entry, first);
                assert_eq!(runtime.control.time, [0, 0, 0, 1, 0, 0]);
            }
            runtime.disconnect(OWNER, 10).unwrap();
            let owner = CallerMmsReportAssociation {
                generation: 2,
                ..OWNER
            };
            let mut candidate = runtime
                .begin(
                    CallerMmsRcbServiceContext {
                        association: owner,
                        now: 11,
                    },
                    CallerBrcbPrincipal::new(b"peer").unwrap(),
                )
                .unwrap();
            candidate.enabled = true;
            runtime.commit(candidate);
            assert_eq!(
                runtime.commit_delivery(old.unwrap()),
                Err(CallerBrcbHistoryError::Stale)
            );
            assert!(
                runtime
                    .prepare_delivery(
                        OWNER,
                        header().options,
                        &mut [],
                        &mut [],
                        CallerIedReportEncodeLimits::default(),
                        &mut []
                    )
                    .is_err()
            );
            for subsequence in 0..3 {
                let (receipt, output) = segment(&runtime, owner);
                let report = CallerIedReport::decode(
                    decode_information_report_borrowed(
                        &output[..receipt.length],
                        Default::default(),
                    )
                    .unwrap(),
                    ReportClass::Buffered,
                    3,
                )
                .unwrap();
                assert_eq!(report.entry_id, Some(second));
                assert_eq!(report.subsequence, Some(subsequence));
                assert_eq!(report.sequence, Some(0));
                runtime.commit_delivery(receipt).unwrap();
            }
            assert_eq!(runtime.control.entry, second);
        }
    }
    #[test]
    fn eviction_during_partial_delivery_refuses_receipt_and_restarts_overflow_at_zero() {
        let mut bytes = [[0; 1024]; 2];
        let mut slots = bytes.each_mut().map(|b| CallerBrcbHistorySlot::new(b));
        let mut runtime = CallerBrcbReportRuntime::new(
            CallerBrcbHistory::new(&mut slots, 1, CallerIedReportEncodeLimits::default()).unwrap(),
        );
        append(&mut runtime, 1);
        append(&mut runtime, 2);
        runtime.control.connected = true;
        runtime.control.enabled = true;
        runtime.control.association = Some(OWNER);
        runtime.control.cursor = Some(runtime.history.cursor(OWNER, None).unwrap());
        let (first, _) = segment(&runtime, OWNER);
        runtime.commit_delivery(first).unwrap();
        let (evicted, _) = segment(&runtime, OWNER);
        append(&mut runtime, 3);
        assert_eq!(
            runtime.commit_delivery(evicted),
            Err(CallerBrcbHistoryError::Stale)
        );
        assert_eq!(runtime.control.entry, [0; 8]);
        let (receipt, output) = segment(&runtime, OWNER);
        let report = CallerIedReport::decode(
            decode_information_report_borrowed(&output[..receipt.length], Default::default())
                .unwrap(),
            ReportClass::Buffered,
            3,
        )
        .unwrap();
        assert_eq!(report.entry_id, Some(2u64.to_be_bytes()));
        assert_eq!(report.subsequence, Some(0));
        assert_eq!(report.buffer_overflow, Some(true));
        runtime.commit_delivery(receipt).unwrap();
        assert_eq!(runtime.control.entry, [0; 8]);
    }
    #[test]
    fn relocation_preserves_active_segments_then_disconnected_reservation_and_resume() {
        let mut bytes = [[0; 1024]; 2];
        let mut slots = bytes.each_mut().map(|b| CallerBrcbHistorySlot::new(b));
        let mut grown = [[0; 1200]; 4];
        let mut grown_slots = grown.each_mut().map(|b| CallerBrcbHistorySlot::new(b));
        let mut replacement = grown_slots.as_mut_slice();
        let mut runtime = CallerBrcbReportRuntime::new(
            CallerBrcbHistory::new(&mut slots, 1, Default::default()).unwrap(),
        );
        let first = append(&mut runtime, 1);
        let second = append(&mut runtime, 2);
        let principal = CallerBrcbPrincipal::new(b"stable-owner").unwrap();
        runtime.control.connected = true;
        runtime.control.enabled = true;
        runtime.control.reservation = 60;
        runtime.control.principal = Some(principal);
        runtime.control.association = Some(OWNER);
        runtime.control.cursor = Some(runtime.history.cursor(OWNER, None).unwrap());
        let (receipt, _) = segment(&runtime, OWNER);
        runtime.commit_delivery(receipt).unwrap();
        let (pending, original_bytes) = segment(&runtime, OWNER);
        let original = runtime.control;
        runtime.relocate_history(&mut replacement).unwrap();
        assert_eq!(runtime.history().capacity(), 4);
        assert_eq!(runtime.control.cursor, original.cursor);
        assert_eq!(runtime.control.principal, original.principal);
        assert_eq!(runtime.control.association, original.association);
        assert_eq!(runtime.control.reservation, 60);
        assert_eq!(runtime.control.entry, original.entry);
        assert_eq!(runtime.control.time, original.time);
        assert!(runtime.enabled() && runtime.control.connected);
        assert_eq!(segment(&runtime, OWNER).1, original_bytes);
        runtime.commit_delivery(pending).unwrap();
        let (receipt, _) = segment(&runtime, OWNER);
        runtime.commit_delivery(receipt).unwrap();
        assert_eq!(runtime.control.entry, first);
        let (pending, _) = segment(&runtime, OWNER);
        runtime.disconnect(OWNER, 10).unwrap();
        let disconnected = runtime.control;
        runtime.relocate_history(&mut replacement).unwrap();
        assert_eq!(runtime.history().capacity(), 2);
        assert_eq!(runtime.control.cursor, disconnected.cursor);
        assert_eq!(runtime.control.expires, Some(60_010));
        assert_eq!(runtime.control.last_now, Some(10));
        assert_eq!(runtime.control.principal, Some(principal));
        assert!(!runtime.enabled() && !runtime.control.connected);
        let owner = CallerMmsReportAssociation {
            generation: 2,
            ..OWNER
        };
        let mut candidate = runtime
            .begin(
                CallerMmsRcbServiceContext {
                    association: owner,
                    now: 11,
                },
                principal,
            )
            .unwrap();
        candidate.enabled = true;
        runtime.commit(candidate);
        assert_eq!(
            runtime.commit_delivery(pending),
            Err(CallerBrcbHistoryError::Stale)
        );
        for subsequence in 0..3 {
            let (receipt, bytes) = segment(&runtime, owner);
            let report = CallerIedReport::decode(
                decode_information_report_borrowed(&bytes[..receipt.length], Default::default())
                    .unwrap(),
                ReportClass::Buffered,
                3,
            )
            .unwrap();
            assert_eq!(report.entry_id, Some(second));
            assert_eq!(report.subsequence, Some(subsequence));
            runtime.commit_delivery(receipt).unwrap();
        }
        assert_eq!(runtime.control.entry, second);
        assert_eq!(runtime.history().next_entry_id(), 3u64.to_be_bytes());
    }
    #[test]
    fn delivery_scheduler_preflights_all_owners_and_yields_on_drop_without_consuming_history() {
        let mut a = [[0; 1024]; 2];
        let mut a_slots = a.each_mut().map(|b| CallerBrcbHistorySlot::new(b));
        let mut b = [[0; 1024]; 2];
        let mut b_slots = b.each_mut().map(|b| CallerBrcbHistorySlot::new(b));
        let mut first = CallerBrcbReportRuntime::new(
            CallerBrcbHistory::new(&mut a_slots, 1, Default::default()).unwrap(),
        );
        let mut second = CallerBrcbReportRuntime::new(
            CallerBrcbHistory::new(&mut b_slots, 11, Default::default()).unwrap(),
        );
        for runtime in [&mut first, &mut second] {
            append(runtime, 1);
            runtime.control.enabled = true;
            runtime.control.connected = true;
            runtime.control.association = Some(OWNER);
            runtime.control.cursor = Some(runtime.history.cursor(OWNER, None).unwrap());
            runtime.control.last_now = Some(10);
        }
        let mut scheduler = CallerBrcbDeliveryScheduler::new(2).unwrap();
        let bad_owner = CallerMmsReportAssociation {
            generation: 2,
            ..OWNER
        };
        let sources = [
            CallerBrcbDeliverySource {
                runtime: &first,
                association: OWNER,
            },
            CallerBrcbDeliverySource {
                runtime: &second,
                association: bad_owner,
            },
        ];
        assert!(matches!(
            scheduler.prepare_selection(10, &sources),
            Err(CallerBrcbDeliveryScheduleError::Source {
                index: 1,
                error: CallerBrcbHistoryError::Owner
            })
        ));
        let sources = [
            CallerBrcbDeliverySource {
                runtime: &first,
                association: OWNER,
            },
            CallerBrcbDeliverySource {
                runtime: &second,
                association: OWNER,
            },
        ];
        assert!(matches!(
            scheduler.prepare_selection(9, &sources),
            Err(CallerBrcbDeliveryScheduleError::Source {
                index: 0,
                error: CallerBrcbHistoryError::Clock
            })
        ));
        assert_eq!(
            scheduler.prepare_selection(10, &sources).unwrap().index(),
            Some(0)
        );
        let turn = scheduler.prepare_selection(10, &sources).unwrap();
        assert_eq!(turn.index(), Some(1));
        turn.commit();
        assert!(matches!(
            scheduler.prepare_selection(9, &sources),
            Err(CallerBrcbDeliveryScheduleError::Clock)
        ));
        assert_eq!(first.history().len(), 1);
        assert_eq!(second.history().len(), 1);
        let duplicated = [
            CallerBrcbDeliverySource {
                runtime: &first,
                association: OWNER,
            },
            CallerBrcbDeliverySource {
                runtime: &first,
                association: OWNER,
            },
        ];
        assert!(matches!(
            scheduler.prepare_selection(10, &duplicated),
            Err(CallerBrcbDeliveryScheduleError::Duplicate {
                first: 0,
                second: 1
            })
        ));
        first.control.enabled = false;
        let sources = [
            CallerBrcbDeliverySource {
                runtime: &first,
                association: bad_owner,
            },
            CallerBrcbDeliverySource {
                runtime: &second,
                association: OWNER,
            },
        ];
        assert_eq!(
            scheduler.prepare_selection(10, &sources).unwrap().index(),
            Some(1)
        );
        second.control.cursor.as_mut().unwrap().next = second.history.next;
        let sources = [
            CallerBrcbDeliverySource {
                runtime: &first,
                association: bad_owner,
            },
            CallerBrcbDeliverySource {
                runtime: &second,
                association: OWNER,
            },
        ];
        let idle = scheduler.prepare_selection(10, &sources).unwrap();
        assert_eq!(idle.index(), None);
        idle.commit();
        assert!(CallerBrcbDeliveryScheduler::new(0).is_err());
        assert!(CallerBrcbDeliveryScheduler::new(65).is_err());
    }
}
