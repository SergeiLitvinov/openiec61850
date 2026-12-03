//! Bounded data-form MMS journals over the retained log core.
use super::{
    AuthorizationPolicy, AuthorizationSubject, AuthorizedService, Data, FixedMmsModel,
    FixedModelError, decode_data, encode_data, is_authorized_reference, object_name_from_reference,
    object_reference, validate,
};
use crate::logging::LogStore;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use openiec61850_mms::{
    data::{BorrowedData, decode_data_borrowed},
    error_pdu::{
        ConfirmedErrorPdu, ErrorClass, ServiceError as NegativeError, encode_confirmed_error,
    },
    iec_values::MmsBinaryTime,
    journal::{
        self as wire, BorrowedJournalCursor, BorrowedLogHistorySnapshot, JournalDataEntry,
        JournalLimits, JournalStart, JournalStop, LogHistoryProfile,
    },
    variable_access::ObjectName,
};

pub(super) struct WireJournal {
    #[cfg(feature = "journal-epochs")]
    epoch: Option<[u8; 32]>,
    pub(super) reference: String,
    pub(super) variable: String,
    pub(super) store: LogStore,
    pub(super) limits: JournalLimits,
    pub(super) tagged: bool,
    // Provenance persists after the last LogControl detaches; application tagged
    // journals cannot acquire this marker by supplying history or metadata.
    pub(super) log_control_owned: bool,
}
#[cfg(all(feature = "sqlite-journal-handoff", any(windows, unix)))]
pub(super) mod handoff;
mod reconfiguration;

/// Request for local, source-qualified journal history metadata.
#[derive(Clone, Copy)]
pub struct JournalHistoryRequest<'a> {
    /// Exact MMS journal scope and name.
    pub journal: ObjectName<'a>,
    /// Exact wire time and EntryID pair.
    pub cursor: BorrowedJournalCursor<'a>,
    /// Application-authenticated source identity.
    pub source: &'a [u8],
    /// Application history identity, rotated on replacement or rollback.
    pub history: &'a [u8],
    /// Source history contract appropriate for the query.
    pub profile: LogHistoryProfile,
    /// Current monotonic observation time in the recovery clock domain.
    pub observed_at_ms: u64,
}

impl FixedMmsModel {
    /// Borrow the retained store for trusted local persistence. Its epoch and
    /// authorization state are managed separately from the saved payload.
    pub fn journal_store(&self, journal: ObjectName<'_>) -> Option<&LogStore> {
        Some(&self.wire_journal(journal)?.store)
    }

    /// Activate a process-local history epoch for this installed journal. A new
    /// installation, including one reconstructed from saved records, starts without
    /// an epoch. Repeated activation of the same installation preserves its epoch.
    /// Returns None for an unknown journal or unavailable OS randomness.
    #[cfg(feature = "journal-epochs")]
    pub fn activate_journal_epoch(&mut self, journal: ObjectName<'_>) -> Option<[u8; 32]> {
        let entry = self.journals.iter_mut().find(|entry| {
            object_name_from_reference(&entry.reference).is_ok_and(|name| name == journal)
        })?;
        if let Some(epoch) = entry.epoch {
            return Some(epoch);
        }
        let mut epoch = [0; 32];
        getrandom::getrandom(&mut epoch).ok()?;
        entry.epoch = Some(epoch);
        Some(epoch)
    }

    /// Epoch of the active journal installation. Reading never creates an epoch.
    #[cfg(feature = "journal-epochs")]
    pub fn journal_epoch(&self, journal: ObjectName<'_>) -> Option<[u8; 32]> {
        self.wire_journal(journal)?.epoch
    }

    /// Capture coherent history coordinates from a locally owned journal without allocation.
    /// The exact MMS time/EntryID pair is looked up in the retained store. An absent
    /// or evicted pair is reported with no anchor position.
    ///
    /// The caller must authenticate the source and association, authorize access to
    /// the journal and its records, and supply a history identity that changes on
    /// replacement, reset or rollback. The caller chooses the profile applicable to
    /// the query. Dense positions come from this store's append order; a dense
    /// traversal requires an unfiltered forward view of the complete retained store.
    /// The reverse profile also requires an unchanged retention boundary.
    /// # Errors
    /// Unknown or association-specific journal, malformed cursor, empty identity
    /// or unsupported profile.
    pub fn journal_history_snapshot<'a>(
        &self,
        journal: ObjectName<'a>,
        cursor: BorrowedJournalCursor<'a>,
        source: &'a [u8],
        history: &'a [u8],
        profile: LogHistoryProfile,
        observed_at_ms: u64,
    ) -> Result<BorrowedLogHistorySnapshot<'a>, FixedModelError> {
        if matches!(journal, ObjectName::AssociationSpecific(_)) {
            return Err(FixedModelError::InvalidIdentifier);
        }
        let id = <[u8; 8]>::try_from(cursor.entry_id)
            .map(u64::from_be_bytes)
            .map_err(|_| FixedModelError::InvalidIdentifier)?;
        let timestamp = unix_time(cursor.time).ok_or(FixedModelError::InvalidIdentifier)?;
        let store = &self
            .wire_journal(journal)
            .ok_or(FixedModelError::InvalidIdentifier)?
            .store;
        let (retained_from, next_position) = store.retained_interval();
        let snapshot = BorrowedLogHistorySnapshot {
            profile,
            source,
            history,
            journal,
            cursor,
            anchor_position: store
                .entry_by_id(id)
                .filter(|entry| entry.timestamp == timestamp)
                .map(|entry| entry.entry_id),
            retained_from,
            next_position,
            observed_at_ms,
        };
        snapshot
            .validate(observed_at_ms, 0)
            .map_err(|_| FixedModelError::InvalidIdentifier)?;
        Ok(snapshot)
    }

    /// Authorize access to the entire retained window before returning a snapshot.
    /// Uses the same LogRead permissions as ReadJournal for the journal, its configured
    /// variable and all retained tagged records. The window describes the whole store,
    /// so a permitted cursor cannot disclose counts or positions of denied records.
    /// Supply the trusted subject of the live association. This method adds no wire service
    /// and performs no source authentication or history-identity generation.
    /// # Errors
    /// LogRead denial, missing journal, invalid retained metadata or malformed request.
    pub fn journal_history_snapshot_authorized<'a, P: AuthorizationPolicy + ?Sized>(
        &self,
        request: JournalHistoryRequest<'a>,
        subject: AuthorizationSubject<'_>,
        policy: &P,
    ) -> Result<BorrowedLogHistorySnapshot<'a>, FixedModelError> {
        let reference =
            object_reference(request.journal).ok_or(FixedModelError::InvalidIdentifier)?;
        let permits =
            |name| is_authorized_reference(policy, subject, AuthorizedService::LogRead, name);
        if !permits(reference.as_str()) {
            return Err(FixedModelError::AccessDenied);
        }
        let journal = self
            .wire_journal(request.journal)
            .ok_or(FixedModelError::InvalidIdentifier)?;
        if !permits(journal.variable.as_str()) {
            return Err(FixedModelError::AccessDenied);
        }
        if journal.tagged {
            for entry in journal.store.entries() {
                let BorrowedData::Structure(fields) =
                    decode_data_borrowed(&entry.encoded_data).map_err(FixedModelError::Data)?
                else {
                    return Err(FixedModelError::InvalidIdentifier);
                };
                let mut fields = fields.iter();
                let Some(BorrowedData::VisibleString(tag)) = fields.next() else {
                    return Err(FixedModelError::InvalidIdentifier);
                };
                if fields.next().is_none()
                    || !matches!(fields.next(), None | Some(BorrowedData::Boolean(false)))
                    || fields.len() != 0
                {
                    return Err(FixedModelError::InvalidIdentifier);
                }
                let tag =
                    core::str::from_utf8(tag).map_err(|_| FixedModelError::InvalidIdentifier)?;
                if !permits(tag) {
                    return Err(FixedModelError::AccessDenied);
                }
            }
        }
        self.journal_history_snapshot(
            request.journal,
            request.cursor,
            request.source,
            request.history,
            request.profile,
            request.observed_at_ms,
        )
    }

    fn wire_journal(&self, name: ObjectName<'_>) -> Option<&WireJournal> {
        self.journals.iter().find(|journal| {
            object_name_from_reference(&journal.reference).is_ok_and(|candidate| candidate == name)
        })
    }

    /// Remove named journals as one trusted engineering transaction, up to 64 targets.
    /// Any attached LogControl blocks deletion, even while disabled. Nonempty history
    /// requires discard_history=true; false preserves it by rejecting the whole batch.
    /// Every target is admitted first. Surviving journal identities/history and producer
    /// caches remain unchanged, with journal indexes remapped. Process declarations,
    /// data sets and report/control state are preserved; no callbacks/events/I/O occur.
    /// Synchronize access and invalidate cached journal discovery/continuation metadata.
    /// This local operation does not implement remote MMS journal deletion.
    /// # Errors
    /// More than 64 targets, unknown/duplicate references, attached producer or preserved history.
    /// Every failure preserves every journal and all service state.
    pub fn remove_journals(
        &mut self,
        references: &[&str],
        discard_history: bool,
    ) -> Result<(), FixedModelError> {
        if references.len() > 64 {
            return Err(FixedModelError::ResourceLimit("journal removal batch"));
        }
        let mut removed = Vec::new();
        for reference in references {
            let index = self
                .journals
                .iter()
                .position(|journal| journal.reference == *reference)
                .ok_or(FixedModelError::InvalidIdentifier)?;
            if removed.contains(&index) {
                return Err(FixedModelError::DuplicateVariable);
            }
            if self.logs.iter().any(|log| log.journal == Some(index))
                || (!discard_history && self.journals[index].store.entries().len() != 0)
            {
                return Err(FixedModelError::AccessDenied);
            }
            removed.push(index);
        }
        if removed.is_empty() {
            return Ok(());
        }
        removed.sort_unstable();
        let mapping: Vec<_> = (0..self.journals.len())
            .map(|index| index - removed.partition_point(|removed| *removed < index))
            .collect();
        for index in removed.into_iter().rev() {
            self.journals.remove(index);
        }
        for log in &mut self.logs {
            log.journal = log.journal.map(|index| mapping[index]);
        }
        Ok(())
    }

    /// Install a bounded data-form journal. Retained LogStore timestamps must use Unix milliseconds.
    /// Each entry exposes one application-selected variable tag and its stored MMS Data value.
    /// # Errors
    /// Duplicate/invalid names, quotas or timestamps outside the MMS six-octet time range.
    pub fn add_journal(
        &mut self,
        reference: String,
        variable: String,
        store: LogStore,
        limits: JournalLimits,
    ) -> Result<(), FixedModelError> {
        object_name_from_reference(&reference)?;
        validate(variable.as_bytes(), limits.max_text)?;
        if self.journals.len() >= 64
            || limits.max_entries == 0
            || limits.max_entries > 256
            || limits.max_pdu_size == 0
            || limits.max_pdu_size > 65536
        {
            return Err(FixedModelError::ResourceLimit("journal configuration"));
        }
        if self.journals.iter().any(|j| j.reference == reference) {
            return Err(FixedModelError::DuplicateVariable);
        }
        for entry in store.entries() {
            binary_time(entry.timestamp).ok_or(FixedModelError::InvalidIdentifier)?;
        }
        self.journals.push(WireJournal {
            #[cfg(feature = "journal-epochs")]
            epoch: None,
            reference,
            variable,
            store,
            limits,
            tagged: false,
            log_control_owned: false,
        });
        Ok(())
    }
    /// Append an application value with explicit UTC Unix milliseconds; retention remains bounded.
    /// Tagged LogControl journals wrap the value with their configured tag and refresh
    /// entry metadata for every bound producer; application history remains unchanged.
    /// # Errors
    /// Unknown journal, out-of-range time or a log/data limit failure.
    pub fn append_journal(
        &mut self,
        reference: &str,
        utc_ms: u64,
        reason: u16,
        value: &Data<'_>,
    ) -> Result<u64, FixedModelError> {
        binary_time(utc_ms).ok_or(FixedModelError::InvalidIdentifier)?;
        let index = self
            .journals
            .iter()
            .position(|journal| journal.reference == reference)
            .ok_or(FixedModelError::InvalidIdentifier)?;
        let journal = &self.journals[index];
        let mut bytes = Vec::new();
        if journal.tagged {
            encode_data(
                &Data::Structure(vec![
                    Data::VisibleString(journal.variable.as_bytes()),
                    value.clone(),
                ]),
                &mut bytes,
            )
            .map_err(FixedModelError::Data)?;
        } else {
            encode_data(value, &mut bytes).map_err(FixedModelError::Data)?;
        }
        let mut store = journal.store.clone();
        let entry = store
            .append(utc_ms, reason, &bytes)
            .map_err(|_| FixedModelError::ResourceLimit("journal append"))?;
        self.commit_log_store(index, store, None)?;
        Ok(entry)
    }
    #[allow(
        clippy::too_many_lines,
        reason = "one bounded journal response applies authorization before encoding"
    )]
    pub(super) fn read_journal(
        &self,
        request: &[u8],
        maximum_response_bytes: usize,
        mut permit: impl FnMut(AuthorizedService, &str) -> bool,
    ) -> Result<Vec<u8>, FixedModelError> {
        let (id, query) = wire::decode_read_journal_request(request, JournalLimits::default())
            .map_err(FixedModelError::VariableAccess)?;
        let reference = object_reference(query.name).ok_or(FixedModelError::InvalidIdentifier)?;
        if !permit(AuthorizedService::LogRead, &reference) {
            return failure(id, 7, 3);
        }
        let Some(journal) = self.wire_journal(query.name) else {
            return failure(id, 7, 2);
        };
        if !permit(AuthorizedService::LogRead, &journal.variable) {
            return failure(id, 7, 3);
        }
        let reverse = matches!(query.stop, Some(JournalStop::Entries(n)) if n < 0);
        let maximum = match query.stop {
            Some(JournalStop::Entries(n)) => n.unsigned_abs() as usize,
            _ => usize::MAX,
        };
        let page_size = maximum.min(journal.limits.max_entries);
        let start_time = match query.start {
            Some(JournalStart::Time(bytes)) => match unix_time(bytes) {
                Some(t) => Some(t),
                None => return failure(id, 4, 3),
            },
            _ => None,
        };
        let stop_time = match query.stop {
            Some(JournalStop::Time(bytes)) => match unix_time(bytes) {
                Some(t) => Some(t),
                None => return failure(id, 4, 3),
            },
            _ => None,
        };
        let start_id = match query.start {
            Some(JournalStart::Entry(bytes)) => {
                let Ok(bytes) = <[u8; 8]>::try_from(bytes) else {
                    return failure(id, 4, 3);
                };
                let entry_id = u64::from_be_bytes(bytes);
                if journal.store.entry_by_id(entry_id).is_none() {
                    return failure(id, 7, 2);
                }
                Some(entry_id)
            }
            _ => None,
        };
        let after_id = if let Some(cursor) = &query.after {
            let Ok(bytes) = <[u8; 8]>::try_from(cursor.entry_id.as_slice()) else {
                return failure(id, 4, 3);
            };
            let entry_id = u64::from_be_bytes(bytes);
            if journal
                .store
                .entry_by_id(entry_id)
                .is_none_or(|entry| unix_time(&cursor.time) != Some(entry.timestamp))
            {
                return failure(id, 7, 2);
            }
            Some(entry_id)
        } else {
            None
        };
        let wanted = journal.tagged
            || query.variables.is_empty()
            || query.variables.contains(&journal.variable.as_bytes());
        let eligible = |entry: &&crate::logging::LogEntry| {
            wanted
                && (!journal.tagged
                    || query.variables.is_empty()
                    || matches!(decode_data(&entry.encoded_data),
                Ok(Data::Structure(values)) if matches!(values.first(), Some(Data::VisibleString(tag)) if query.variables.contains(tag))))
                && start_time.is_none_or(|t| {
                    if reverse {
                        entry.timestamp <= t
                    } else {
                        entry.timestamp >= t
                    }
                })
                && stop_time.is_none_or(|t| {
                    if reverse {
                        entry.timestamp >= t
                    } else {
                        entry.timestamp <= t
                    }
                })
                && start_id.is_none_or(|id| {
                    if reverse {
                        entry.entry_id <= id
                    } else {
                        entry.entry_id >= id
                    }
                })
                && after_id.is_none_or(|id| {
                    if reverse {
                        entry.entry_id < id
                    } else {
                        entry.entry_id > id
                    }
                })
        };
        let selected: Vec<_> = if reverse {
            journal
                .store
                .entries()
                .rev()
                .filter(eligible)
                .take(page_size.saturating_add(1))
                .collect()
        } else {
            journal
                .store
                .entries()
                .filter(eligible)
                .take(page_size.saturating_add(1))
                .collect()
        };
        let response_limits = JournalLimits {
            max_pdu_size: journal.limits.max_pdu_size.min(maximum_response_bytes),
            ..journal.limits
        };
        let selected_count = selected.len().min(maximum);
        let mut more = false;
        let mut entries = Vec::new();
        let mut entries_bytes = 0usize;
        for entry in selected.into_iter().take(page_size) {
            let variables = if journal.tagged {
                let Data::Structure(values) =
                    decode_data(&entry.encoded_data).map_err(FixedModelError::Data)?
                else {
                    return failure(id, 4, 0);
                };
                let (tag, value, include_reason) = match values.as_slice() {
                    [Data::VisibleString(tag), value] => (tag, value, true),
                    [Data::VisibleString(tag), value, Data::Boolean(false)] => (tag, value, false),
                    _ => return failure(id, 4, 0),
                };
                let reference =
                    core::str::from_utf8(tag).map_err(|_| FixedModelError::InvalidIdentifier)?;
                if !permit(AuthorizedService::LogRead, reference) {
                    return failure(id, 7, 3);
                }
                let reason = [
                    u8::try_from(entry.reason).map_err(|_| FixedModelError::InvalidIdentifier)?
                ];
                let mut bytes = Vec::new();
                if include_reason {
                    encode_data(
                        &Data::Structure(vec![
                            value.clone(),
                            Data::BitString(openiec61850_mms::BitString {
                                unused_bits: 2,
                                bytes: &reason,
                            }),
                        ]),
                        &mut bytes,
                    )
                } else {
                    encode_data(value, &mut bytes)
                }
                .map_err(FixedModelError::Data)?;
                vec![(tag.to_vec(), bytes)]
            } else {
                vec![(
                    journal.variable.as_bytes().to_vec(),
                    entry.encoded_data.clone(),
                )]
            };
            let entry = JournalDataEntry {
                entry_id: entry.entry_id.to_be_bytes().to_vec(),
                time: binary_time(entry.timestamp)
                    .expect("journal UTC range")
                    .to_vec(),
                variables,
            };
            let Ok(entry_bytes) =
                wire::measure_read_journal_entry(entry.as_borrowed(), response_limits)
            else {
                return failure(id, 3, 0);
            };
            let Some(next_bytes) = entries_bytes.checked_add(entry_bytes) else {
                return failure(id, 3, 0);
            };
            // Every accepted nonterminal prefix reserves space for moreFollows.
            let next_more = entries.len() + 1 < selected_count;
            let Ok(size) = wire::measure_read_journal_pdu(id, next_bytes, next_more) else {
                return failure(id, 3, 0);
            };
            if size > response_limits.max_pdu_size {
                if entries.is_empty() {
                    return failure(id, 3, 0);
                }
                break;
            }
            entries_bytes = next_bytes;
            more = next_more;
            entries.push(entry);
        }
        let mut response = Vec::new();
        match wire::encode_read_journal_response(id, &entries, more, response_limits, &mut response)
        {
            Ok(()) => Ok(response),
            Err(_) => failure(id, 3, 0),
        }
    }
}
pub(super) fn binary_time(unix: u64) -> Option<[u8; 6]> {
    MmsBinaryTime::from_unix_milliseconds_utc(unix)
        .ok()?
        .octets()
        .try_into()
        .ok()
}
fn unix_time(bytes: &[u8]) -> Option<u64> {
    MmsBinaryTime::from_octets(bytes)
        .ok()?
        .unix_milliseconds_utc()
        .ok()
}
fn failure(id: u32, class: u8, value: i64) -> Result<Vec<u8>, FixedModelError> {
    let mut bytes = Vec::new();
    encode_confirmed_error(
        ConfirmedErrorPdu {
            invoke_id: id,
            modifier_position: None,
            service_error: NegativeError {
                error_class: ErrorClass { class, value },
                additional_code: None,
                additional_description: None,
                service_specific_information: None,
            },
        },
        &mut bytes,
    )
    .map_err(|_| FixedModelError::ResourceLimit("journal error response"))?;
    Ok(bytes)
}
