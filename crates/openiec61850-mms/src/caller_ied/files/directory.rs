//! Bounded retained directory scan; no partial publication or allocation.
use super::{
    BorrowedFileName, BorrowedFileRequest, BorrowedFileResponse, BorrowedMmsRequest,
    BorrowedMmsResponseValue, ByteStream, CallerIedClient, CallerIedClientError,
    CallerMmsPollError, CallerMmsPollTurn, FileError, FileLimits, Infallible, MmsPhase,
    MmsResponseLimits, OperationContext, fmt,
};
use crate::file_service::{
    BorrowedDirectoryEntry, BorrowedFileDirectoryResponse, decode_file_directory_response_borrowed,
};

/// One independent caller PDU region. Bytes are not erased during initialization/recovery.
pub struct CallerDirectorySlot<'a> {
    bytes: &'a mut [u8],
    length: usize,
}
impl<'a> CallerDirectorySlot<'a> {
    /// Empty retention slot referencing explicit caller storage.
    pub fn new(bytes: &'a mut [u8]) -> Self {
        Self { bytes, length: 0 }
    }
    /// Recover the original raw region; stale bytes are not a directory result.
    pub fn into_storage(self) -> &'a mut [u8] {
        self.bytes
    }
}
/// Whole scan resource limits; protocol receive/transmit regions are additional.
#[derive(Clone, Copy, Debug)]
pub struct CallerDirectoryLimits {
    /// Declared active slot prefix; also maximum accepted pages.
    pub max_pages: usize,
    /// Maximum total entries.
    pub max_entries: usize,
    /// Total filename component bytes, matching the hosted concatenated-name profile.
    pub max_name_bytes: usize,
    /// Total retained complete response PDU bytes.
    pub max_pdu_bytes: usize,
    /// Whole-scan filename pair comparisons; zero permits only pages requiring no comparison.
    pub max_comparisons: usize,
    /// Conservative whole-scan comparison charge: both complete names for each pair,
    /// including early mismatches. Does not measure decoding or wall-clock time.
    pub max_comparison_bytes: usize,
    /// Per-page wire name/entry profile.
    pub wire: FileLimits,
}
/// Explicit directory scan state; all partial results remain unpublished.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerDirectoryPhase {
    /// Next page may be queued or is awaiting acknowledgement.
    Scanning,
    /// Final page and whole-result admission complete.
    Complete,
    /// Explicit cancellation or failure; recover original client/storage.
    Failed,
}
/// Whole scan failure.
#[derive(Debug, Eq, PartialEq)]
pub enum CallerDirectoryError<E> {
    /// Original association/request/response error.
    Client(CallerIedClientError<E>),
    /// Specification filename profile.
    Name(FileError),
    /// Invalid state or nonexclusive/nonassociated client.
    State,
    /// Original scan deadline expired.
    Deadline,
    /// Declared entry/page/name/PDU budget or individual caller region exhausted.
    Limit,
    /// Empty continued page cannot provide a next exclusive marker.
    Stalled,
    /// Duplicate/cycling concatenated wire filename within/across pages.
    Duplicate,
    /// Confirmed negative response, without implied retry.
    Negative,
    /// Correlation or response shape mismatch.
    Response,
}
impl<E: fmt::Display> fmt::Display for CallerDirectoryError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Client(e) => e.fmt(f),
            Self::Name(e) => e.fmt(f),
            Self::State => f.write_str("caller directory state"),
            Self::Deadline => f.write_str("caller directory deadline"),
            Self::Limit => f.write_str("caller directory limit"),
            Self::Stalled => f.write_str("caller directory stalled"),
            Self::Duplicate => f.write_str("caller directory duplicate/cycle"),
            Self::Negative => f.write_str("caller directory negative response"),
            Self::Response => f.write_str("caller directory response"),
        }
    }
}
impl<E: core::error::Error + 'static> core::error::Error for CallerDirectoryError<E> {}
/// Rejected attachment preserves original association, slots and every byte.
pub struct CallerDirectoryAttachError<'p, 'm, 'o, 'r, 's, 'b> {
    client: CallerIedClient<'p, 'm, 'o, 'r>,
    slots: &'s mut [CallerDirectorySlot<'b>],
    reason: CallerDirectoryError<Infallible>,
}
impl fmt::Debug for CallerDirectoryAttachError<'_, '_, '_, '_, '_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallerDirectoryAttachError")
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}
impl<'p, 'm, 'o, 'r, 's, 'b> CallerDirectoryAttachError<'p, 'm, 'o, 'r, 's, 'b> {
    /// Inspect admission error without losing original owners.
    pub const fn reason(&self) -> &CallerDirectoryError<Infallible> {
        &self.reason
    }
    /// Recover unchanged association/slot table.
    pub fn into_parts(
        self,
    ) -> (
        CallerIedClient<'p, 'm, 'o, 'r>,
        &'s mut [CallerDirectorySlot<'b>],
    ) {
        (self.client, self.slots)
    }
}
/// Immutable complete retained result; independent of transport receive/client lifetime.
/// Does not prove a coherent remote filesystem snapshot during concurrent changes.
pub struct CallerDirectorySnapshot<'s, 'b> {
    slots: &'s [CallerDirectorySlot<'b>],
    wire: FileLimits,
    entries: usize,
}
impl CallerDirectorySnapshot<'_, '_> {
    /// Accepted page count, including an empty final page.
    pub const fn pages(&self) -> usize {
        self.slots.len()
    }
    /// Total retained entries.
    pub const fn len(&self) -> usize {
        self.entries
    }
    /// Whether the complete result has no entries.
    pub const fn is_empty(&self) -> bool {
        self.entries == 0
    }
    /// Decode one immutable retained complete page; all input was validated before retention.
    /// # Panics
    /// Only if an internal invariant of preflighted mappings or immutable validated storage is broken.
    pub fn page(&self, index: usize) -> Option<BorrowedFileDirectoryResponse<'_>> {
        self.slots.get(index).map(|slot| {
            decode_file_directory_response_borrowed(&slot.bytes[..slot.length], self.wire)
                .expect("validated retained directory page")
                .1
        })
    }
    /// Borrowed entry traversal in received page order; names remain opaque wire components.
    /// # Panics
    /// Only if an internal invariant of preflighted mappings or immutable validated storage is broken.
    pub fn entries(&self) -> impl Iterator<Item = BorrowedDirectoryEntry<'_>> + '_ {
        self.slots.iter().flat_map(|slot| {
            decode_file_directory_response_borrowed(&slot.bytes[..slot.length], self.wire)
                .expect("validated retained directory page")
                .1
                .entries
                .iter()
        })
    }
}
/// Original-exclusive-client directory continuation with bounded caller retention.
/// A final page publishes atomically after complete quota/duplicate admission. No automatic
/// retry/reconnect, filesystem interpretation or Drop I/O. Cancel before abandoning a pending
/// scan or explicitly close the original external transport. Raw stale bytes are not erased.
/// Duplicate checks re-decode retained names and are quadratic in bounded entry count;
/// memory bounds do not imply a hard CPU-time guarantee.
pub struct CallerDirectoryScan<'n, 'p, 'm, 'o, 'r, 's, 'b> {
    client: CallerIedClient<'p, 'm, 'o, 'r>,
    specification: Option<BorrowedFileName<'n>>,
    slots: &'s mut [CallerDirectorySlot<'b>],
    limits: CallerDirectoryLimits,
    deadline: u64,
    phase: CallerDirectoryPhase,
    pending: Option<u32>,
    pages: usize,
    entries: usize,
    name_bytes: usize,
    pdu_bytes: usize,
    work: (usize, usize),
}
impl<'n, 'p, 'm, 'o, 'r, 's, 'b> CallerDirectoryScan<'n, 'p, 'm, 'o, 'r, 's, 'b> {
    /// Validate all scan budgets/owners before resetting the declared active slot prefix.
    /// None selects peer root; supplied components are sent verbatim without wildcards.
    /// # Errors
    /// Invalid specification/budgets/slots or busy/nonassociated client; owners returned.
    #[allow(
        clippy::result_large_err,
        reason = "Return original caller owners without allocation"
    )]
    pub fn new(
        client: CallerIedClient<'p, 'm, 'o, 'r>,
        specification: Option<BorrowedFileName<'n>>,
        slots: &'s mut [CallerDirectorySlot<'b>],
        limits: CallerDirectoryLimits,
        deadline: u64,
    ) -> Result<Self, CallerDirectoryAttachError<'p, 'm, 'o, 'r, 's, 'b>> {
        let reason = if let Some(e) =
            specification.and_then(|name| name.validate(limits.wire).err())
        {
            Some(CallerDirectoryError::Name(e))
        } else if limits.max_pages == 0
            || limits.max_pages > slots.len()
            || limits.max_entries == 0
            || limits.max_name_bytes == 0
            || limits.max_pdu_bytes == 0
            || limits.wire.max_directory_entries == 0
            || limits.wire.max_name_components == 0
            || limits.wire.max_component_length == 0
            || slots[..limits.max_pages].iter().any(|s| s.bytes.is_empty())
        {
            Some(CallerDirectoryError::Limit)
        } else if client.mms().phase() != MmsPhase::Associated || client.mms().pending_count() != 0
        {
            Some(CallerDirectoryError::State)
        } else {
            None
        };
        if let Some(reason) = reason {
            return Err(CallerDirectoryAttachError {
                client,
                slots,
                reason,
            });
        }
        for slot in &mut slots[..limits.max_pages] {
            slot.length = 0;
        }
        Ok(Self {
            client,
            specification,
            slots,
            limits,
            deadline,
            phase: CallerDirectoryPhase::Scanning,
            pending: None,
            pages: 0,
            entries: 0,
            name_bytes: 0,
            pdu_bytes: 0,
            work: (0, 0),
        })
    }
    /// Current acknowledged scan state.
    pub const fn phase(&self) -> CallerDirectoryPhase {
        self.phase
    }
    /// Accepted pages/entries/name bytes/PDU bytes; no partial result view.
    pub const fn progress(&self) -> (usize, usize, usize, usize) {
        (self.pages, self.entries, self.name_bytes, self.pdu_bytes)
    }
    /// Accepted filename comparisons and conservative full-name byte charge.
    pub const fn comparison_work(&self) -> (usize, usize) {
        self.work
    }
    /// Pending original invoke ID.
    pub const fn pending(&self) -> Option<u32> {
        self.pending
    }
    /// Inspect original client without parallel mutation.
    pub const fn client(&self) -> &CallerIedClient<'p, 'm, 'o, 'r> {
        &self.client
    }
    /// Complete immutable view after final page admission.
    pub fn complete(&self) -> Option<CallerDirectorySnapshot<'_, 'b>> {
        (self.phase == CallerDirectoryPhase::Complete).then(|| CallerDirectorySnapshot {
            slots: &self.slots[..self.pages],
            wire: self.limits.wire,
            entries: self.entries,
        })
    }
    /// One injected event/transport turn, without extending scan deadline.
    /// # Errors
    /// Original transport/protocol failure; explicit cancellation/recovery required.
    pub fn poll_next<S: ByteStream>(
        &mut self,
        stream: &mut S,
        context: OperationContext<'_>,
    ) -> Result<CallerMmsPollTurn<'_>, CallerMmsPollError<S::Error>> {
        let context = context.with_deadline(self.deadline);
        self.deadline = context.deadline_ms();
        context.checkpoint().map_err(|stop| {
            CallerMmsPollError::Stream(openiec61850_osi::TpktStreamError::Stopped(stop))
        })?;
        self.client.poll_next(stream, context)
    }
    /// Admit interleaved reports without advancing the directory scan.
    /// # Errors
    /// Original DATA/router/backpressure error.
    pub fn accept_reports<E>(
        &self,
        epoch: u64,
        router: &mut super::super::report::CallerReportRouter<'_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<super::super::report::CallerReportRoute, CallerIedClientError<E>> {
        self.client.accept_report_router(epoch, router)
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
        router: &mut super::super::report::CallerReportRouter<'_, '_, '_, '_, '_, '_, '_>,
        now: u64,
        deadline: u64,
    ) -> Result<super::super::report::CallerReportRoute, CallerIedClientError<E>> {
        self.client
            .accept_report_router_with_deadline(epoch, router, now, deadline)
    }
    /// Queue one next page with exact last received filename as exclusive marker.
    /// Admission failure preserves state/marker for retry before the unchanged deadline.
    /// # Errors
    /// Pending request, deadline, page budget or original request admission.
    /// # Panics
    /// Only if immutable retained page validation invariants are broken.
    pub fn advance<E>(&mut self, now: u64) -> Result<Option<u32>, CallerDirectoryError<E>> {
        if self.phase != CallerDirectoryPhase::Scanning {
            return Ok(None);
        }
        if now >= self.deadline {
            self.cancel::<E>()?;
            return Err(CallerDirectoryError::Deadline);
        }
        if self.pending.is_some() {
            return Err(CallerDirectoryError::State);
        }
        if self.pages >= self.limits.max_pages {
            self.phase = CallerDirectoryPhase::Failed;
            return Err(CallerDirectoryError::Limit);
        }
        let after = if self.pages == 0 {
            None
        } else {
            let slot = &self.slots[self.pages - 1];
            decode_file_directory_response_borrowed(&slot.bytes[..slot.length], self.limits.wire)
                .expect("validated retained page")
                .1
                .entries
                .iter()
                .last()
                .map(|entry| entry.name)
        };
        let id = self
            .client
            .client
            .queue_next(
                self.deadline,
                BorrowedMmsRequest::File {
                    request: BorrowedFileRequest::Directory {
                        specification: self.specification,
                        after,
                    },
                    limits: self.limits.wire,
                },
                self.client.limits,
            )
            .map_err(|e| CallerDirectoryError::Client(CallerIedClientError::Mms(e)))?;
        self.pending = Some(id);
        Ok(Some(id))
    }
    /// Accept one complete correlated page before any region write; copy the exact wire PDU.
    /// # Errors
    /// Negative/shape/correlation/deadline failure, resource exhaustion, stalled/cycling names.
    #[allow(
        clippy::too_many_lines,
        reason = "Keep complete phase admission and state commit together"
    )]
    /// # Panics
    /// Only if an internal invariant of preflighted mappings or immutable validated storage is broken.
    pub fn accept_response<E>(
        &mut self,
        now: u64,
        mut limits: MmsResponseLimits,
    ) -> Result<CallerDirectoryPhase, CallerDirectoryError<E>> {
        if self.phase != CallerDirectoryPhase::Scanning {
            return Err(CallerDirectoryError::State);
        }
        let id = self.pending.ok_or(CallerDirectoryError::State)?;
        if now >= self.deadline {
            self.cancel::<E>()?;
            return Err(CallerDirectoryError::Deadline);
        }
        limits.files = self.limits.wire;
        let outcome = (|| {
            let length = self
                .client
                .client
                .received_payload::<E>()
                .map_err(|e| CallerDirectoryError::Client(CallerIedClientError::Mms(e)))?
                .len();
            let response = self
                .client
                .accept_response(now, limits)
                .map_err(|e| CallerDirectoryError::Client(CallerIedClientError::Mms(e)))?;
            if response.invoke_id != id {
                return Err(CallerDirectoryError::Response);
            }
            let page = match response.value {
                BorrowedMmsResponseValue::File(BorrowedFileResponse::Directory(page)) => page,
                BorrowedMmsResponseValue::Negative(_) => {
                    return Err(CallerDirectoryError::Negative);
                }
                _ => return Err(CallerDirectoryError::Response),
            };
            let next = admit(
                &self.slots[..self.pages],
                self.slots.get(self.pages),
                self.limits,
                (self.pages, self.entries, self.name_bytes, self.pdu_bytes),
                self.work,
                length,
                page,
            )?;
            Ok((length, next, page.more_follows))
        })();
        if self.client.mms().pending_operation(id).is_none() {
            self.pending = None;
        }
        let (length, next, more) = match outcome {
            Ok(value) => value,
            Err(e) => {
                self.phase = CallerDirectoryPhase::Failed;
                return Err(e);
            }
        };
        let payload = self
            .client
            .client
            .received_payload::<E>()
            .map_err(|e| CallerDirectoryError::Client(CallerIedClientError::Mms(e)))?;
        self.slots[self.pages].bytes[..length].copy_from_slice(payload);
        self.slots[self.pages].length = length;
        (self.pages, self.entries, self.name_bytes, self.pdu_bytes) = next.usage;
        self.work = next.work;
        if !more {
            self.phase = CallerDirectoryPhase::Complete;
        }
        Ok(self.phase)
    }
    /// Retire a pending local request, hiding partial pages; no remote snapshot claim.
    /// # Errors
    /// Original cancellation rejection preserves pending metadata.
    pub fn cancel<E>(&mut self) -> Result<(), CallerDirectoryError<E>> {
        if self.phase == CallerDirectoryPhase::Complete {
            return Ok(());
        }
        self.phase = CallerDirectoryPhase::Failed;
        if let Some(id) = self.pending {
            if self.client.mms().pending_operation(id).is_some() {
                self.client
                    .mms_mut()
                    .cancel(id)
                    .map_err(|e| CallerDirectoryError::Client(CallerIedClientError::Mms(e)))?;
            }
            self.pending = None;
        }
        Ok(())
    }
    /// Detach a complete snapshot from client lifetime, retaining original independent slots.
    /// # Errors
    /// Incomplete/failed scan is returned intact for explicit cancellation/recovery.
    #[allow(
        clippy::result_large_err,
        reason = "Return original scan owners without allocation"
    )]
    /// # Panics
    /// Only if an internal invariant of preflighted mappings or immutable validated storage is broken.
    pub fn into_snapshot(
        self,
    ) -> Result<
        (
            CallerIedClient<'p, 'm, 'o, 'r>,
            CallerDirectorySnapshot<'s, 'b>,
        ),
        Self,
    > {
        if self.phase != CallerDirectoryPhase::Complete {
            return Err(self);
        }
        let snapshot = CallerDirectorySnapshot {
            slots: &self.slots[..self.pages],
            wire: self.limits.wire,
            entries: self.entries,
        };
        Ok((self.client, snapshot))
    }
    /// Recover original association/raw slots and phase/pending metadata. Partial/stale raw
    /// bytes are not a completed directory; this function does not implicitly cancel.
    pub fn into_parts(
        self,
    ) -> (
        CallerIedClient<'p, 'm, 'o, 'r>,
        &'s mut [CallerDirectorySlot<'b>],
        CallerDirectoryPhase,
        Option<u32>,
    ) {
        (self.client, self.slots, self.phase, self.pending)
    }
}
fn same_name<E>(
    a: BorrowedFileName<'_>,
    b: BorrowedFileName<'_>,
    limits: CallerDirectoryLimits,
    work: &mut (usize, usize),
) -> Result<bool, CallerDirectoryError<E>> {
    let comparisons = work
        .0
        .checked_add(1)
        .filter(|n| *n <= limits.max_comparisons)
        .ok_or(CallerDirectoryError::Limit)?;
    let bytes = a
        .iter()
        .chain(b.iter())
        .try_fold(work.1, |total, part| {
            total
                .checked_add(part.len())
                .filter(|n| *n <= limits.max_comparison_bytes)
        })
        .ok_or(CallerDirectoryError::Limit)?;
    *work = (comparisons, bytes);
    Ok(a.iter()
        .flat_map(|part| part.iter())
        .eq(b.iter().flat_map(|part| part.iter())))
}

struct Admission {
    usage: (usize, usize, usize, usize),
    work: (usize, usize),
}

// Shared pure admission for the bound IED scan and owner-coordinated retained directory.
fn admit<E>(
    previous_slots: &[CallerDirectorySlot<'_>],
    destination: Option<&CallerDirectorySlot<'_>>,
    limits: CallerDirectoryLimits,
    current: (usize, usize, usize, usize),
    mut work: (usize, usize),
    length: usize,
    page: BorrowedFileDirectoryResponse<'_>,
) -> Result<Admission, CallerDirectoryError<E>> {
    if page.more_follows && page.entries.is_empty() {
        return Err(CallerDirectoryError::Stalled);
    }
    let entries = current
        .1
        .checked_add(page.entries.len())
        .filter(|n| *n <= limits.max_entries)
        .ok_or(CallerDirectoryError::Limit)?;
    let pdu_bytes = current
        .3
        .checked_add(length)
        .filter(|n| *n <= limits.max_pdu_bytes)
        .ok_or(CallerDirectoryError::Limit)?;
    if current.0 >= limits.max_pages || destination.is_none_or(|slot| length > slot.bytes.len()) {
        return Err(CallerDirectoryError::Limit);
    }
    if page.more_follows && current.0 + 1 >= limits.max_pages {
        return Err(CallerDirectoryError::Limit);
    }
    let mut name_bytes = current.2;
    for (index, entry) in page.entries.iter().enumerate() {
        for part in entry.name.iter() {
            name_bytes = name_bytes
                .checked_add(part.len())
                .filter(|n| *n <= limits.max_name_bytes)
                .ok_or(CallerDirectoryError::Limit)?;
        }
        for previous in page.entries.iter().take(index) {
            if same_name(previous.name, entry.name, limits, &mut work)? {
                return Err(CallerDirectoryError::Duplicate);
            }
        }
        for slot in previous_slots {
            let previous =
                decode_file_directory_response_borrowed(&slot.bytes[..slot.length], limits.wire)
                    .map_err(CallerDirectoryError::Name)?
                    .1;
            for old in previous.entries.iter() {
                if same_name(old.name, entry.name, limits, &mut work)? {
                    return Err(CallerDirectoryError::Duplicate);
                }
            }
        }
    }
    Ok(Admission {
        usage: (current.0 + 1, entries, name_bytes, pdu_bytes),
        work,
    })
}

mod retention;
pub use retention::*;
