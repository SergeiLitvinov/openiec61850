//! Retained entry buffers and explicit local journal selection policy.
use super::{
    BorrowedJournalCursor, BorrowedJournalDataEntry, BorrowedJournalEntry, BorrowedJournalFilters,
    BorrowedJournalQuery, BorrowedLogHistorySnapshot, Error, JournalLimits, LogHistoryProfile, SEQ,
    borrowed, decode_read_journal_borrowed,
};
use crate::{variable_access::ObjectName, writer};
use openiec61850_ber::decode_tlv;
mod access;
mod selection;
pub use access::*;
mod prepared;
pub use prepared::CallerJournalPreparedAppend;
mod batch;
pub use batch::{CallerJournalAppendState, CallerJournalPreparedBatch};

/// One independent caller record buffer and application time-order key.
pub struct CallerJournalRecordSlot<'memory> {
    bytes: &'memory mut [u8],
    length: usize,
    time_key: u64,
}

impl core::fmt::Debug for CallerJournalRecordSlot<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CallerJournalRecordSlot")
            .field("length", &self.length)
            .field("capacity", &self.capacity())
            .finish_non_exhaustive()
    }
}
impl<'memory> CallerJournalRecordSlot<'memory> {
    /// Start empty without clearing caller bytes.
    pub const fn new(bytes: &'memory mut [u8]) -> Self {
        Self {
            bytes,
            length: 0,
            time_key: 0,
        }
    }
    /// Stage a retained record already loaded into the prefix of `bytes`.
    /// [`CallerJournalStore::restore`] validates its encoding, key order and quotas.
    /// # Errors
    /// The retained length is zero or exceeds the supplied buffer.
    pub fn from_retained(
        bytes: &'memory mut [u8],
        length: usize,
        time_key: u64,
    ) -> Result<Self, Error> {
        if length == 0 || length > bytes.len() {
            return Err(invalid("journal record length"));
        }
        Ok(Self {
            bytes,
            length,
            time_key,
        })
    }
    /// Available complete encoded entry capacity.
    pub const fn capacity(&self) -> usize {
        self.bytes.len()
    }
    /// Retained entry TLV, or an empty slice for an unused slot.
    pub fn encoded(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
    /// Application time-order key of the retained record, if present.
    pub fn time_key(&self) -> Option<u64> {
        (self.length != 0).then_some(self.time_key)
    }
    /// Recover original bytes and used prefix length without clearing them.
    pub fn into_storage(self) -> (&'memory mut [u8], usize) {
        (self.bytes, self.length)
    }
}
/// Retained-record and complete-entry quotas.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerJournalStoreLimits {
    /// Maximum retained records.
    pub max_records: usize,
    /// Maximum total retained entry TLV bytes.
    pub max_total_bytes: usize,
    /// Maximum complete single record bytes.
    pub max_record_bytes: usize,
    /// Shared entry Data/text/identity/variable quotas and explicit variable encoding.
    pub entries: JournalLimits,
}
impl Default for CallerJournalStoreLimits {
    fn default() -> Self {
        Self {
            max_records: 1024,
            max_total_bytes: 4 * 1024 * 1024,
            max_record_bytes: 65_536,
            entries: JournalLimits::default(),
        }
    }
}
/// One journal in caller slot storage. Exact opaque IDs are unique while retained.
/// Retained records are in nondecreasing application time-key order. Keys are not inferred from
/// opaque IDs or four/six-octet TimeOfDay; the application supplies a consistent clock mapping.
/// No automatic eviction, authorization, event hook or normative query policy is installed.
pub struct CallerJournalStore<'name, 'slots, 'memory> {
    name: ObjectName<'name>,
    slots: &'slots mut [CallerJournalRecordSlot<'memory>],
    count: usize,
    bytes: usize,
    retained_from: u64,
    limits: CallerJournalStoreLimits,
}

impl core::fmt::Debug for CallerJournalStore<'_, '_, '_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CallerJournalStore")
            .field("count", &self.count)
            .field("encoded_size", &self.bytes)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}
impl<'name, 'slots, 'memory> CallerJournalStore<'name, 'slots, 'memory> {
    /// Attach new or retained slots, validating every record, key order and opaque ID uniqueness.
    /// Used records must precede empty slots. Failures preserve every slot's bytes/metadata.
    /// Each attachment starts a new append-position history at zero. Give it a new history
    /// identity before exposing snapshots, even when restoring previously retained slots.
    /// # Errors
    /// Invalid name/records, holes, repeated IDs, decreasing keys or exceeded quotas.
    pub fn attach(
        name: ObjectName<'name>,
        slots: &'slots mut [CallerJournalRecordSlot<'memory>],
        limits: CallerJournalStoreLimits,
    ) -> Result<Self, Error> {
        Self::attach_at(name, slots, limits, 0, None)
    }

    /// Restore positions from an application-owned checkpoint of the same journal history.
    /// The records, bounds and history identity must come from one coherent checkpoint.
    /// The application verifies that identity and owns persistence and crash recovery.
    /// # Errors
    /// Invalid slots or a retained interval inconsistent with the slot count.
    pub fn restore(
        name: ObjectName<'name>,
        slots: &'slots mut [CallerJournalRecordSlot<'memory>],
        limits: CallerJournalStoreLimits,
        retained_from: u64,
        next_position: u64,
    ) -> Result<Self, Error> {
        Self::attach_at(name, slots, limits, retained_from, Some(next_position))
    }

    fn attach_at(
        name: ObjectName<'name>,
        slots: &'slots mut [CallerJournalRecordSlot<'memory>],
        limits: CallerJournalStoreLimits,
        retained_from: u64,
        next_position: Option<u64>,
    ) -> Result<Self, Error> {
        writer::measured(|writer| {
            crate::variable_access::borrowed::encode_object_name(
                name,
                crate::variable_access::VariableAccessLimits::default(),
                writer,
            )
        })?;
        let mut count = 0;
        let mut bytes = 0;
        let mut empty = false;
        for (index, slot) in slots.iter().enumerate() {
            if slot.length == 0 {
                empty = true;
                continue;
            }
            if empty {
                return Err(invalid("contiguous journal records"));
            }
            check(index + 1, limits.max_records, "journal records")?;
            check(slot.length, limits.max_record_bytes, "journal record bytes")?;
            bytes = total(bytes, slot.length, limits.max_total_bytes)?;
            if slot.length > slot.bytes.len() {
                return Err(invalid("journal record length"));
            }
            count += 1;
        }
        let computed_end = u64::try_from(count)
            .ok()
            .and_then(|count| retained_from.checked_add(count))
            .ok_or_else(|| invalid("journal checkpoint position interval"))?;
        if next_position.is_some_and(|next| next != computed_end) {
            return Err(invalid("journal checkpoint position interval"));
        }

        let mut previous = None;
        for (index, slot) in slots[..count].iter().enumerate() {
            let entry = decode_entry(slot.encoded(), limits.entries)?;
            if previous.is_some_and(|key| key > slot.time_key) {
                return Err(invalid("journal time-key order"));
            }
            for prior in &slots[..index] {
                if decode_entry(prior.encoded(), limits.entries)?
                    .cursor
                    .entry_id
                    == entry.cursor.entry_id
                {
                    return Err(invalid("unique retained journal entry IDs"));
                }
            }
            previous = Some(slot.time_key);
        }
        Ok(Self {
            name,
            slots,
            count,
            bytes,
            retained_from,
            limits,
        })
    }
    /// Original journal identity, independent of retained entries and local history counters.
    pub const fn name(&self) -> ObjectName<'name> {
        self.name
    }
    /// Retained record count.
    pub const fn len(&self) -> usize {
        self.count
    }
    /// Whether no records are retained.
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }
    /// Used record bytes across all slots.
    pub const fn retained_bytes(&self) -> usize {
        self.bytes
    }
    /// Validated record in append order, borrowing store memory.
    pub fn entry_at(&self, index: usize) -> Option<BorrowedJournalEntry<'_>> {
        self.slots
            .get(index)
            .filter(|_| index < self.count)
            .and_then(|slot| decode_entry(slot.encoded(), self.limits.entries).ok())
    }
    /// Capture a coherent retention window and exact time/EntryID anchor without allocation.
    /// A missing pair yields no position. Positions follow committed appends and prefix
    /// eviction. An aborted reservation consumes no position.
    ///
    /// The caller authenticates the source and association, authorizes delivery, and
    /// supplies a distinct history identity for each attachment/reset. Use the dense
    /// profile only for unfiltered forward traversal of the complete retained store.
    /// Reverse recovery requires a retention boundary that has not advanced.
    /// # Errors
    /// Invalid cursor bounds, association-specific journal, empty identity, unsupported profile,
    /// or a retained record that cannot be decoded during lookup.
    pub fn history_snapshot<'a>(
        &self,
        cursor: BorrowedJournalCursor<'a>,
        source: &'a [u8],
        history: &'a [u8],
        profile: LogHistoryProfile,
        observed_at_ms: u64,
    ) -> Result<BorrowedLogHistorySnapshot<'a>, Error>
    where
        'name: 'a,
    {
        let mut snapshot =
            self.prepare_history_snapshot(cursor, source, history, profile, observed_at_ms)?;
        snapshot.anchor_position = self.anchor_position(cursor)?;
        Ok(snapshot)
    }

    /// Read the exact anchor and retention bounds in one local observation.
    /// Returns (anchor, first retained position, next append position).
    /// # Errors
    /// Invalid cursor, association-specific journal, or a retained record that cannot be decoded
    /// during lookup.
    pub fn history_coordinates(
        &self,
        cursor: BorrowedJournalCursor<'_>,
    ) -> Result<(Option<u64>, u64, u64), Error> {
        self.check_history_cursor(cursor)?;
        Ok((
            self.anchor_position(cursor)?,
            self.retained_from,
            self.position(self.count)
                .ok_or(invalid("journal append position"))?,
        ))
    }

    fn anchor_position(&self, cursor: BorrowedJournalCursor<'_>) -> Result<Option<u64>, Error> {
        for (index, slot) in self.slots[..self.count].iter().enumerate() {
            let entry = decode_entry(slot.encoded(), self.limits.entries)?;
            if entry.cursor == cursor {
                return self
                    .position(index)
                    .map(Some)
                    .ok_or_else(|| invalid("journal append position"));
            }
        }
        Ok(None)
    }

    /// Authorize the entire retention window before returning any history metadata.
    /// The policy must grant history access through
    /// [`CallerJournalAccessPolicy::authorize_history_source`] and permit each complete
    /// retained entry. Bind the authenticated association and its trusted source and history
    /// identifiers in that policy before exposing the snapshot.
    /// A denial returns no coordinates, including when the requested anchor was readable.
    /// # Errors
    /// Invalid request or denied aggregate or per-entry access.
    pub fn history_snapshot_authorized<'a>(
        &self,
        cursor: BorrowedJournalCursor<'a>,
        source: &'a [u8],
        history: &'a [u8],
        profile: LogHistoryProfile,
        observed_at_ms: u64,
        policy: &mut impl CallerJournalAccessPolicy,
    ) -> Result<BorrowedLogHistorySnapshot<'a>, CallerJournalAccessError>
    where
        'name: 'a,
    {
        let mut snapshot =
            self.prepare_history_snapshot(cursor, source, history, profile, observed_at_ms)?;
        let denied = CallerJournalAccessError::AccessDenied { index: None };
        if !policy.authorize_history_source(
            CallerJournalHistoryAccess {
                journal: self.name,
                cursor,
                profile,
                retained_entries: self.count,
            },
            source,
            history,
        ) {
            return Err(denied);
        }
        let query = BorrowedJournalQuery {
            name: self.name,
            start: None,
            stop: None,
            after: None,
            variables: BorrowedJournalFilters::from_slice(&[]),
        };
        for (index, slot) in self.slots[..self.count].iter().enumerate() {
            let entry = decode_entry(slot.encoded(), self.limits.entries)?;
            if !policy.authorize_entry(CallerJournalEntryAccess {
                query,
                index,
                retained_index: index,
                time_key: slot.time_key,
                entry,
            }) {
                return Err(denied);
            }
            if entry.cursor == cursor {
                snapshot.anchor_position = Some(
                    self.position(index)
                        .ok_or_else(|| invalid("journal append position"))?,
                );
            }
        }
        Ok(snapshot)
    }

    fn prepare_history_snapshot<'a>(
        &self,
        cursor: BorrowedJournalCursor<'a>,
        source: &'a [u8],
        history: &'a [u8],
        profile: LogHistoryProfile,
        observed_at_ms: u64,
    ) -> Result<BorrowedLogHistorySnapshot<'a>, Error>
    where
        'name: 'a,
    {
        self.check_history_cursor(cursor)?;
        let snapshot = BorrowedLogHistorySnapshot {
            profile,
            source,
            history,
            journal: self.name,
            cursor,
            anchor_position: None,
            retained_from: self.retained_from,
            next_position: self
                .position(self.count)
                .ok_or(invalid("journal append position"))?,
            observed_at_ms,
        };
        snapshot
            .validate(observed_at_ms, 0)
            .map_err(|_| invalid("journal history identity or profile"))?;
        Ok(snapshot)
    }

    fn check_history_cursor(&self, cursor: BorrowedJournalCursor<'_>) -> Result<(), Error> {
        if matches!(self.name, ObjectName::AssociationSpecific(_))
            || cursor.entry_id.is_empty()
            || cursor.entry_id.len() > self.limits.entries.max_entry_id
            || crate::iec_values::MmsBinaryTime::from_octets(cursor.time).is_err()
        {
            return Err(invalid("journal history cursor or scope"));
        }
        Ok(())
    }

    fn position(&self, offset: usize) -> Option<u64> {
        self.retained_from.checked_add(u64::try_from(offset).ok()?)
    }
    /// Append a data-form entry using the common codec and explicit application clock key.
    /// Every failure preserves all bytes/metadata; success preserves the unused record-buffer tail.
    /// # Errors
    /// Invalid entry, duplicate ID, decreasing key, quotas, full store or short slot.
    pub fn append(
        &mut self,
        entry: BorrowedJournalDataEntry<'_>,
        time_key: u64,
    ) -> Result<(), Error> {
        self.append_values(
            entry.entry_id,
            entry.time,
            &entry.variables.iter(),
            time_key,
        )
    }
    pub(crate) fn append_values<'a>(
        &mut self,
        id: &[u8],
        occurrence: &[u8],
        values: &(impl Iterator<Item = (&'a [u8], &'a [u8])> + Clone),
        time_key: u64,
    ) -> Result<(), Error> {
        self.prepare_values(id, occurrence, values, time_key)?
            .commit();
        Ok(())
    }
    pub(crate) fn prepare_values<'store, 'a>(
        &'store mut self,
        id: &[u8],
        occurrence: &[u8],
        values: &(impl Iterator<Item = (&'a [u8], &'a [u8])> + Clone),
        time_key: u64,
    ) -> Result<CallerJournalPreparedAppend<'store, 'name, 'slots, 'memory>, Error> {
        self.prepare_values_with_reasons(
            id,
            occurrence,
            &values.clone().map(|(t, v)| (t, v, None)),
            time_key,
        )
    }
    pub(crate) fn prepare_values_with_reasons<'store, 'a>(
        &'store mut self,
        id: &[u8],
        occurrence: &[u8],
        values: &(impl Iterator<Item = (&'a [u8], &'a [u8], Option<u8>)> + Clone),
        time_key: u64,
    ) -> Result<CallerJournalPreparedAppend<'store, 'name, 'slots, 'memory>, Error> {
        let encode = |writer: &mut writer::Writer<'_>| {
            borrowed::encode_data_entry(id, occurrence, values, self.limits.entries, writer)
        };
        let length = writer::measured(encode)?;
        self.admit(id, time_key, length)?;
        writer::encode_into(self.slots[self.count].bytes, encode)?;
        Ok(CallerJournalPreparedAppend::new(self, time_key, length))
    }
    /// Retain the exact entry TLV from a fully validated one-entry terminal response.
    /// Supports data, event and annotation forms and detaches them from input storage.
    /// The response's invoke ID is envelope metadata and is not retained.
    /// # Errors
    /// Invalid/nonterminal/multiple-entry response or complete append admission failure.
    pub fn append_response(&mut self, input: &[u8], time_key: u64) -> Result<(), Error> {
        let (_, page) = decode_read_journal_borrowed(input, self.limits.entries)?;
        if page.more_follows || page.entries.len() != 1 {
            return Err(invalid("one terminal journal entry"));
        }
        let entry = page.entries.iter().next().ok_or(invalid("journal entry"))?;
        let encoded = page.entries.encoded();
        self.admit(entry.cursor.entry_id, time_key, encoded.len())?;
        self.slots[self.count].bytes[..encoded.len()].copy_from_slice(encoded);
        self.commit(time_key, encoded.len());
        Ok(())
    }
    /// Explicitly evict up to `count` oldest records without clearing their bytes.
    /// Slot owners/metadata rotate within the previously used prefix; payloads are not copied.
    /// Subsequent appends reuse the vacated buffers; old continuation identities may become unknown.
    /// # Panics
    /// Only if the stored journal position invariant has been violated.
    pub fn remove_oldest(&mut self, count: usize) -> usize {
        let count = count.min(self.count);
        self.retained_from = self.position(count).expect("retained positions fit");
        self.bytes -= self.slots[..count]
            .iter()
            .map(|slot| slot.length)
            .sum::<usize>();
        self.slots[..self.count].rotate_left(count);
        let remaining = self.count - count;
        for slot in &mut self.slots[remaining..self.count] {
            slot.length = 0;
            slot.time_key = 0;
        }
        self.count = remaining;
        count
    }
    /// Recover original slot owners and retained records in their current order.
    /// A subsequent attachment starts a new position history.
    pub fn into_slots(self) -> &'slots mut [CallerJournalRecordSlot<'memory>] {
        self.slots
    }

    /// Borrow the retained records and their inclusive start and exclusive end positions.
    /// The shared borrow keeps records and bounds coherent while the application copies them.
    /// Persist these with the journal and history identities before using [`Self::restore`].
    /// # Panics
    /// Only if the stored journal position invariant has been violated.
    pub fn checkpoint(&self) -> (&[CallerJournalRecordSlot<'memory>], u64, u64) {
        let next = self.position(self.count).expect("retained positions fit");
        (&self.slots[..self.count], self.retained_from, next)
    }

    /// Recover the retained slots and their inclusive start and exclusive end positions.
    /// Pass the same bounds and slots to [`Self::restore`] to keep append positions.
    /// # Panics
    /// Only if the stored journal position invariant has been violated.
    pub fn into_checkpoint(self) -> (&'slots mut [CallerJournalRecordSlot<'memory>], u64, u64) {
        let (_, start, end) = self.checkpoint();
        (self.slots, start, end)
    }
    fn admit(&self, id: &[u8], key: u64, length: usize) -> Result<(), Error> {
        self.admit_at(
            id,
            key,
            length,
            Admission {
                index: self.count,
                bytes: self.bytes,
                previous: self.count.checked_sub(1).map(|i| self.slots[i].time_key),
            },
        )
    }
    fn admit_at(
        &self,
        id: &[u8],
        key: u64,
        length: usize,
        admission: Admission,
    ) -> Result<(), Error> {
        let next = admission
            .index
            .checked_add(1)
            .and_then(|count| self.position(count));
        if next.is_none() {
            return Err(invalid("journal append position"));
        }
        check(
            admission.index.saturating_add(1),
            self.limits.max_records,
            "journal records",
        )?;
        check(length, self.limits.max_record_bytes, "journal record bytes")?;
        total(admission.bytes, length, self.limits.max_total_bytes)?;
        let slot = self
            .slots
            .get(admission.index)
            .ok_or(invalid("journal record slots"))?;
        if length > slot.capacity() {
            return Err(
                openiec61850_ber::SliceEncodeError::BufferTooSmall { required: length }.into(),
            );
        }
        if admission.previous.is_some_and(|previous| previous > key) {
            return Err(invalid("journal time-key order"));
        }
        for slot in &self.slots[..self.count] {
            if decode_entry(slot.encoded(), self.limits.entries)?
                .cursor
                .entry_id
                == id
            {
                return Err(invalid("unique retained journal entry IDs"));
            }
        }
        Ok(())
    }
    fn commit(&mut self, key: u64, length: usize) {
        self.slots[self.count].length = length;
        self.slots[self.count].time_key = key;
        self.count += 1;
        self.bytes += length;
    }
}
#[derive(Clone, Copy)]
struct Admission {
    index: usize,
    bytes: usize,
    previous: Option<u64>,
}
fn decode_entry(bytes: &[u8], limits: JournalLimits) -> Result<BorrowedJournalEntry<'_>, Error> {
    let (tlv, rest) = decode_tlv(bytes)?;
    if tlv.tag != SEQ || !rest.is_empty() {
        return Err(invalid("complete journal entry TLV"));
    }
    borrowed::entry(tlv.value, limits)
}
fn invalid(message: &'static str) -> Error {
    Error::MissingField(message)
}
fn check(size: usize, maximum: usize, resource: &'static str) -> Result<(), Error> {
    if size > maximum {
        Err(Error::ResourceLimitExceeded {
            resource,
            limit: maximum,
        })
    } else {
        Ok(())
    }
}
fn total(before: usize, amount: usize, maximum: usize) -> Result<usize, Error> {
    let size = before
        .checked_add(amount)
        .ok_or(invalid("journal byte counter"))?;
    check(size, maximum, "journal retained bytes")?;
    Ok(size)
}
