//! Live MMS report-control mapping and bounded unsolicited emission.
use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
mod buffered;
#[cfg(all(test, feature = "std"))]
mod profiling;
mod reconfiguration;
use super::{
    AccessResult, AlternateAccess, AssociationId, AuthorizedService, Data, DataSetError,
    FixedMmsModel, FixedModelError, OBJECT_ACCESS_DENIED, OBJECT_NON_EXISTENT, ObjectName,
    TYPE_INCONSISTENT, VariableSpecification, WriteResult, decode_data, encode_data,
    object_name_from_reference, select_data, type_attributes, validate,
};
use crate::{
    report_control::{RcbAttribute as A, RcbError, ReportControlBlock},
    reporting::{
        InclusionReason, Report, ReportClass, ReportConfig, ReportEngine, ReportLimits,
        TriggerOptions,
    },
};
use buffered::{Buffered, ReplayAdvance};
use openiec61850_mms::BitString;

#[derive(Clone)]
struct PendingReport {
    fresh: bool,
    cache: Vec<Vec<u8>>,
    bytes: Vec<u8>,
    report_time: Option<[u8; 6]>,
    segmented_overflow: Option<(u64, bool)>,
    buffered: BufferedEmission,
}

#[derive(Clone)]
enum BufferedEmission {
    Replay(ReplayAdvance),
    Retain(Report, [u8; 6]),
    None,
}

const ATTRIBUTES: &[(&str, A)] = &[
    ("RptID", A::ReportId),
    ("RptEna", A::ReportEnabled),
    ("Resv", A::Reserved),
    ("DatSet", A::DataSet),
    ("ConfRev", A::ConfigurationRevision),
    ("BufTm", A::BufferTime),
    ("SqNum", A::SequenceNumber),
    ("TrgOps", A::TriggerOptions),
    ("IntgPd", A::IntegrityPeriod),
    ("GI", A::GeneralInterrogation),
    ("PurgeBuf", A::PurgeBuffer),
    ("BufOvfl", A::BufferOverflow),
];
const BRCB_ORDER: &[usize] = &[0, 1, 3, 4, 12, 5, 6, 7, 8, 9, 10, 13, 14, 15, 16];
const EXTENDED: &[&str] = &["OptFlds", "EntryID", "TimeofEntry", "ResvTms", "Owner"];
const URCB_ORDER: &[usize] = &[0, 1, 2, 3, 4, 12, 5, 6, 7, 8, 9, 16];

/// Hosted report structure options from the pinned upstream server mapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReportEdition {
    /// Neither class exposes Owner or ResvTms.
    Edition1,
    /// Editions 2 and 2.1 use the same two independent server options.
    Edition2 {
        /// Publish the owning peer address for both classes.
        owner: bool,
        /// Publish the writable BRCB reservation duration.
        resv_tms: bool,
    },
}
#[derive(Clone)]
pub(super) struct WireReport {
    pub(super) domain: Vec<u8>,
    reference: String,
    pub(super) names: Vec<Vec<u8>>,
    scalar_indices: Vec<usize>,
    order: Vec<usize>,
    core: ReportControlBlock,
    members: Vec<String>,
    data_set: crate::data_set::DataSet,
    report_time: Option<[u8; 6]>,
    values: Vec<Vec<u8>>,
    cache: Vec<Vec<u8>>,
    options: [u8; 2],
    buffered: Buffered,
    pending: Option<PendingReport>,
    #[cfg(all(test, feature = "std"))]
    profile_emitted: u64,
    #[cfg(all(test, feature = "std"))]
    profile_stop_after: Option<u64>,
}
impl WireReport {
    pub(super) fn bound_data_set(&self) -> &crate::data_set::DataSet {
        &self.data_set
    }
    pub(super) fn aggregate_item(&self) -> &[u8] {
        // Every report starts with the generated base + "$RptID" attribute.
        &self.names[0][..self.names[0].len() - b"$RptID".len()]
    }
    pub(super) fn static_seed(&self) -> super::StaticReportControl<'_> {
        let config = self.core.engine().config();
        super::StaticReportControl {
            domain: &self.domain,
            item: self.aggregate_item(),
            report_id: &config.report_id,
            data_set: &config.data_set,
            class: config.class,
            configuration_revision: config.configuration_revision,
            buffer_time: config.buffer_time,
            integrity_period: config.integrity_period,
            triggers: config.triggers,
            limits: self.core.engine().limits(),
            options: self.options,
        }
    }
    fn matches(&self, name: ObjectName<'_>) -> Option<usize> {
        let ObjectName::DomainSpecific { domain_id, item_id } = name else {
            return None;
        };
        if self.domain != domain_id {
            return None;
        }
        self.names
            .iter()
            .position(|name| name == item_id)
            .map(|pos| self.scalar_indices[pos])
    }
    pub(super) fn is_aggregate(&self, name: ObjectName<'_>) -> bool {
        let ObjectName::DomainSpecific { domain_id, item_id } = name else {
            return false;
        };
        self.domain == domain_id && self.aggregate_item() == item_id
    }
    fn field_type(
        &self,
        index: usize,
    ) -> openiec61850_mms::variable_access::type_description::TypeDescription {
        use openiec61850_mms::variable_access::type_description::TypeDescription as T;
        match index {
            0 | 3 => T::VisibleString(-129),
            1 | 2 | 9 | 10 | 11 => T::Boolean,
            6 => T::Unsigned(
                if self.core.engine().config().class == ReportClass::Unbuffered {
                    8
                } else {
                    16
                },
            ),
            7 => T::BitString(-6),
            12 => T::BitString(-10),
            13 => T::OctetString(8),
            14 => T::BinaryTime(true),
            15 => T::Integer(16),
            16 => T::OctetString(-64),
            _ => T::Unsigned(32),
        }
    }
    fn order(&self) -> &[usize] {
        &self.order
    }
    fn component_index(&self, name: &[u8]) -> Option<usize> {
        self.order()
            .iter()
            .copied()
            .find(|&index| Self::component_name(index) == name)
    }

    pub(super) fn component_item(&self, name: &[u8]) -> Option<&[u8]> {
        let index = self.component_index(name)?;
        let position = self
            .scalar_indices
            .iter()
            .position(|&field| field == index)?;
        Some(&self.names[position])
    }

    fn read_selection(&self, access: Option<&AlternateAccess<'_>>) -> Option<Data<'_>> {
        if let Some(AlternateAccess::Component(name)) = access {
            return decode_data(&self.cache[self.component_index(name)?]).ok();
        }
        let fields = self
            .order()
            .iter()
            .map(|&index| decode_data(&self.cache[index]))
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        select_data(
            Data::Structure(fields),
            access,
            &type_attributes::schema(&self.aggregate_type()),
        )
    }

    pub(super) fn selection_permitted(
        &self,
        access: Option<&AlternateAccess<'_>>,
        permitted: &dyn Fn(ObjectName<'_>) -> bool,
    ) -> bool {
        let check = |component: &[u8]| {
            self.component_item(component).is_some_and(|item_id| {
                permitted(ObjectName::DomainSpecific {
                    domain_id: &self.domain,
                    item_id,
                })
            })
        };
        let all = || {
            self.order()
                .iter()
                .all(|&index| check(Self::component_name(index)))
        };
        let path_allowed = |steps: &[super::AlternateAccessStep<'_>]| match steps.first() {
            Some(super::AlternateAccessStep::Component(name)) => check(name),
            None => all(),
            _ => false,
        };
        match access {
            None => all(),
            Some(AlternateAccess::Component(name)) => check(name),
            Some(AlternateAccess::Path(steps)) => path_allowed(steps),
            Some(AlternateAccess::Branches(branches)) => branches
                .iter()
                .all(|branch| path_allowed(super::branch_access::path(branch))),
            _ => false,
        }
    }
    fn component_name(index: usize) -> &'static [u8] {
        if index < ATTRIBUTES.len() {
            ATTRIBUTES[index].0.as_bytes()
        } else {
            EXTENDED[index - ATTRIBUTES.len()].as_bytes()
        }
    }
    fn aggregate_type(
        &self,
    ) -> openiec61850_mms::variable_access::type_description::TypeDescription {
        use openiec61850_mms::variable_access::type_description::{
            TypeComponent, TypeDescription as T,
        };
        T::Structure(
            self.order()
                .iter()
                .map(|&index| TypeComponent {
                    name: Some(Self::component_name(index).to_vec()),
                    description: self.field_type(index),
                })
                .collect(),
        )
    }
    fn refresh(&mut self) -> Result<(), FixedModelError> {
        self.cache = self.emission_cache(self.buffered.entry_id, self.buffered.time, None)?;
        Ok(())
    }
    fn emission_cache(
        &self,
        entry_id: u64,
        time: [u8; 6],
        projected: Option<(u16, bool)>,
    ) -> Result<Vec<Vec<u8>>, FixedModelError> {
        let core = &self.core;
        let mut cache = Vec::new();
        for (name, attr) in ATTRIBUTES {
            let mut bytes = Vec::new();
            if *name == "TrgOps" {
                let bits = [wire_triggers(core.engine().config().triggers)];
                encode_data(
                    &Data::BitString(BitString {
                        unused_bits: 2,
                        bytes: &bits,
                    }),
                    &mut bytes,
                )
                .map_err(FixedModelError::Data)?;
            } else if *name == "SqNum" {
                let sequence =
                    projected.map_or_else(|| core.engine().next_sequence_number(), |p| p.0);
                let sequence = if core.engine().config().class == ReportClass::Unbuffered {
                    sequence & 255
                } else {
                    sequence
                };
                encode_data(&Data::Unsigned(u64::from(sequence)), &mut bytes)
                    .map_err(FixedModelError::Data)?;
            } else if *attr == A::BufferOverflow && projected.is_some() {
                encode_data(&Data::Boolean(projected.is_some_and(|p| p.1)), &mut bytes)
                    .map_err(FixedModelError::Data)?;
            } else {
                core.read_attribute(*attr, &mut bytes)
                    .map_err(FixedModelError::Report)?;
            }
            cache.push(bytes);
        }
        let mut options = Vec::new();
        encode_data(
            &Data::BitString(BitString {
                unused_bits: 6,
                bytes: &self.options,
            }),
            &mut options,
        )
        .map_err(FixedModelError::Data)?;
        cache.push(options);
        if core.engine().config().class == ReportClass::Buffered || self.order.contains(&16) {
            let id = entry_id.to_be_bytes();
            for value in [
                Data::OctetString(&id),
                Data::BinaryTime(&time),
                Data::Integer(i64::from(self.buffered.reservation_seconds)),
                Data::OctetString(&self.buffered.peer),
            ] {
                let mut bytes = Vec::new();
                encode_data(&value, &mut bytes).map_err(FixedModelError::Data)?;
                cache.push(bytes);
            }
        }
        Ok(cache)
    }
    fn emission_timestamp(
        &self,
        value: &Report,
        replay_time: Option<[u8; 6]>,
        utc: [u8; 8],
        now: u64,
    ) -> Result<Option<[u8; 6]>, FixedModelError> {
        if self.options[0] & 0x20 == 0 && value.entry_id.is_none() {
            return Ok(None);
        }
        if let Some(time) = replay_time.or(self.report_time) {
            return Ok(Some(time));
        }
        report_timestamp(
            utc,
            now,
            value
                .entries
                .iter()
                .map(|e| e.recorded_at)
                .min()
                .unwrap_or(now),
        )
        .map(Some)
    }
    pub(super) fn expire_reservation(&mut self, now: u64) {
        if self
            .buffered
            .expires
            .is_some_and(|deadline| now >= deadline)
        {
            self.buffered.identity.clear();
            self.buffered.peer.clear();
            self.buffered.expires = None;
            self.buffered.reservation_seconds = 0;
            // These cached fields contain only bounded, already validated encodings.
            let _ = self.refresh();
        }
    }
    pub(super) fn disconnect(&mut self, owner: AssociationId, now: u64) {
        if self.core.owner() != Some(owner) {
            return;
        }
        self.pending = None;
        self.buffered.rewind();
        if self.buffered.reservation_seconds > 0 {
            self.buffered.expires = Some(now.saturating_add(
                u64::try_from(self.buffered.reservation_seconds).unwrap_or(0) * 1000,
            ));
        } else {
            self.buffered.identity.clear();
            self.buffered.peer.clear();
        }
        self.core.disconnect(owner);
        // Cached fields are encodings of previously validated values and configuration.
        let _ = self.refresh();
    }
}
fn wire_triggers(triggers: TriggerOptions) -> u8 {
    [
        (InclusionReason::DataChange, 0x40),
        (InclusionReason::QualityChange, 0x20),
        (InclusionReason::DataUpdate, 0x10),
        (InclusionReason::Integrity, 0x08),
        (InclusionReason::GeneralInterrogation, 0x04),
    ]
    .into_iter()
    .filter(|(reason, _)| triggers.includes(*reason))
    .fold(0, |bits, (_, bit)| bits | bit)
}
impl FixedMmsModel {
    /// Select the report schema before installing any RCBs. Without an explicit selection
    /// the existing hosted field set is used (11 URCB and 15 BRCB members).
    /// # Errors
    /// Refuses a schema change while report controls are installed.
    pub fn set_report_edition(&mut self, edition: ReportEdition) -> Result<(), FixedModelError> {
        if !self.reports.is_empty() {
            return Err(FixedModelError::InvalidComponentSchema);
        }
        self.report_edition = Some(edition);
        Ok(())
    }
    /// Remove hosted report controls as one synchronized engineering transaction.
    /// Names are domain-specific base items such as LLN0$RP$r or LLN0$BR$r.
    /// Enabled/owned/reserved controls, active segmentation/replay, pending transport
    /// output and dependent data-set/report/log/journal references reject removal.
    /// With discard_history=false, queued events or retained BRCB history also reject;
    /// true explicitly discards that inactive history. Process declarations and sets
    /// are preserved; only report metadata/runtime mappings are removed. No callbacks
    /// or value events run. Invalidate external cached report metadata before resuming.
    /// # Errors
    /// Unknown/duplicate names, more than 16 targets, busy controls or dependencies.
    /// Every target is admitted before mutation; failure preserves all report state.
    pub fn remove_report_controls(
        &mut self,
        names: &[ObjectName<'_>],
        discard_history: bool,
    ) -> Result<(), FixedModelError> {
        if names.len() > 16 {
            return Err(FixedModelError::ResourceLimit("report removal batch"));
        }
        let mut removed = Vec::new();
        for name in names {
            let ObjectName::DomainSpecific { domain_id, item_id } = name else {
                return Err(FixedModelError::InvalidIdentifier);
            };
            let index = self
                .reports
                .iter()
                .position(|report| {
                    report.domain == *domain_id
                        && report.names[0].strip_suffix(b"$RptID") == Some(*item_id)
                })
                .ok_or(FixedModelError::InvalidIdentifier)?;
            if removed.contains(&index) {
                return Err(FixedModelError::DuplicateVariable);
            }
            let report = &self.reports[index];
            if report.core.owner().is_some()
                || report.pending.is_some()
                || !report.core.engine().engineering_removable(discard_history)
                || !report.buffered.engineering_discardable(discard_history)
            {
                return Err(FixedModelError::AccessDenied);
            }
            for item in &report.names {
                let field = super::FixedVariable {
                    domain: report.domain.clone(),
                    item: item.clone(),
                    encoded_value: Vec::new(),
                };
                if self.declaration_binding_matches(&field, true) {
                    return Err(FixedModelError::InvalidComponentSchema);
                }
            }
            removed.push(index);
        }
        if removed.is_empty() {
            return Ok(());
        }
        removed.sort_unstable();
        let cursor = self.report_cursor % self.reports.len();
        let cursor = cursor - removed.partition_point(|removed| *removed < cursor);
        let mut removed = removed.into_iter().peekable();
        let mut index = 0;
        self.reports.retain(|_| {
            let keep = removed.next_if_eq(&index).is_none();
            index += 1;
            keep
        });
        self.report_cursor = if self.reports.is_empty() {
            0
        } else {
            cursor % self.reports.len()
        };
        Ok(())
    }

    /// Supply authenticated reconnect identity and the peer's IPv4/IPv6 address for BRCB ownership.
    /// Reuse identity only after authenticating the replacement association. Identity is never emitted.
    /// # Errors
    /// Empty/oversized identity, invalid address length, duplicate registration or association quota.
    pub fn set_report_peer(
        &mut self,
        owner: AssociationId,
        identity: &[u8],
        address: &[u8],
    ) -> Result<(), FixedModelError> {
        if identity.is_empty()
            || identity.len() > 256
            || !matches!(address.len(), 4 | 16)
            || self.report_peers.contains_key(&owner)
            || self.report_peers.len() >= 256
        {
            return Err(FixedModelError::InvalidIdentifier);
        }
        self.report_peers
            .insert(owner, (identity.to_vec(), address.to_vec()));
        Ok(())
    }
    /// Install one bounded RCB over a static data set with component/index selections before admitting clients.
    /// Names use LN$RP$instance or LN$BR$instance. At most sixteen RCBs are retained.
    /// Buffered instances retain bounded history for cursor recovery.
    /// # Errors
    /// Invalid/duplicate reference, unresolved data set, unsupported selections or engine bounds.
    #[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
    pub fn add_report_control(
        &mut self,
        domain: &[u8],
        item: &[u8],
        config: ReportConfig,
        limits: ReportLimits,
    ) -> Result<(), FixedModelError> {
        validate(config.report_id.as_bytes(), 129)?;
        validate(config.data_set.as_bytes(), 129)?;
        if config.buffer_time > u64::from(u32::MAX)
            || config
                .integrity_period
                .is_some_and(|v| v > u64::from(u32::MAX))
        {
            return Err(FixedModelError::InvalidIdentifier);
        }
        validate(domain, self.max_type_identifier_length)?;
        validate(item, self.max_type_identifier_length)?;
        let fields: Vec<_> = item.split(|b| *b == b'$').collect();
        let fc = if config.class == ReportClass::Buffered {
            &b"BR"[..]
        } else {
            &b"RP"[..]
        };
        if fields.len() != 3 || fields[1] != fc || fields.iter().any(|v| v.is_empty()) {
            return Err(FixedModelError::InvalidIdentifier);
        }
        if self.reports.len() >= 16 {
            return Err(FixedModelError::ResourceLimit("report controls"));
        }
        if self
            .position(ObjectName::DomainSpecific {
                domain_id: domain,
                item_id: item,
            })
            .is_some()
        {
            return Err(FixedModelError::DuplicateVariable);
        }
        let data_set = self
            .data_sets
            .static_definition(&config.data_set)
            .ok_or_else(|| {
                FixedModelError::DataSet(DataSetError::NotFound(config.data_set.clone()))
            })?;
        let members = report_references(data_set, false)?;
        let data_set = data_set.clone();
        let core = ReportControlBlock::new(
            ReportEngine::new_indexed(config, members.clone(), limits)
                .map_err(|e| FixedModelError::Report(e.into()))?,
        );
        let buffered = core.engine().config().class == ReportClass::Buffered;
        let (owner, resv_tms) = match self.report_edition {
            None => (buffered, buffered),
            Some(ReportEdition::Edition1) => (false, false),
            Some(ReportEdition::Edition2 { owner, resv_tms }) => (owner, resv_tms),
        };
        let order: Vec<_> = (if buffered { BRCB_ORDER } else { URCB_ORDER })
            .iter()
            .copied()
            .filter(|&i| (i != 16 || owner) && (i != 15 || resv_tms))
            .collect();
        let scalar_indices: Vec<_> = if self.report_edition.is_some() {
            order.clone()
        } else {
            (0..if buffered { 17 } else { 13 }).collect()
        };
        let names: Vec<_> = scalar_indices
            .iter()
            .map(|&index| {
                let name = if index < ATTRIBUTES.len() {
                    ATTRIBUTES[index].0
                } else {
                    EXTENDED[index - ATTRIBUTES.len()]
                };
                let mut n = item.to_vec();
                n.push(b'$');
                n.extend_from_slice(name.as_bytes());
                n
            })
            .collect();
        for name in &names {
            validate(name, self.max_type_identifier_length)?;
            if self
                .position(ObjectName::DomainSpecific {
                    domain_id: domain,
                    item_id: name,
                })
                .is_some()
                || self.reports.iter().any(|r| {
                    r.matches(ObjectName::DomainSpecific {
                        domain_id: domain,
                        item_id: name,
                    })
                    .is_some()
                })
            {
                return Err(FixedModelError::DuplicateVariable);
            }
        }
        let mut report = WireReport {
            domain: domain.to_vec(),
            reference: format!(
                "{}/{}",
                String::from_utf8_lossy(domain),
                String::from_utf8_lossy(item)
            ),
            names,
            scalar_indices,
            order,
            core,
            values: vec![Vec::new(); members.len()],
            members,
            data_set,
            report_time: None,
            cache: Vec::new(),
            options: [0x58, 0x80],
            buffered: Buffered::new(limits.max_pending_events, limits.max_pending_bytes),
            pending: None,
            #[cfg(all(test, feature = "std"))]
            profile_emitted: 0,
            #[cfg(all(test, feature = "std"))]
            profile_stop_after: None,
        };
        self.seed_report(&mut report)?;
        report.refresh()?;
        self.reports.push(report);
        Ok(())
    }
    /// Set initial optional fields before admitting an association. Bit zero is reserved;
    /// the lower six bits of the final octet are padding. UTC is supplied by set_utc_time.
    /// # Errors
    /// Unknown/owned control or fields incompatible with the report class.
    pub fn configure_report_options(
        &mut self,
        reference: &str,
        options: [u8; 2],
    ) -> Result<(), FixedModelError> {
        let report = self
            .reports
            .iter_mut()
            .find(|r| r.reference == reference)
            .ok_or(FixedModelError::InvalidIdentifier)?;
        if report.core.owner().is_some()
            || options[0] & 0x80 != 0
            || options[1] & 0x3f != 0
            || (report.core.engine().config().class == ReportClass::Unbuffered
                && options[0] & 3 != 0)
        {
            return Err(FixedModelError::InvalidIdentifier);
        }
        if options[0] & 0x04 != 0 {
            report_references(&report.data_set, true)?;
        }
        report.options = options;
        report.refresh()
    }
    pub(super) fn has_report_name(&self, name: ObjectName<'_>) -> bool {
        self.reports
            .iter()
            .any(|report| report.is_aggregate(name) || report.matches(name).is_some())
    }

    pub(super) fn report_type(
        &self,
        name: ObjectName<'_>,
    ) -> Option<openiec61850_mms::variable_access::type_description::TypeDescription> {
        for report in &self.reports {
            if report.is_aggregate(name) {
                return Some(report.aggregate_type());
            }
            if let Some(index) = report.matches(name) {
                return Some(report.field_type(index));
            }
        }
        None
    }
    pub(super) fn read_report<'a>(
        &'a self,
        specification: &VariableSpecification<'_>,
    ) -> Option<AccessResult<'a>> {
        self.read_report_guarded(specification, None)
    }

    pub(super) fn read_report_guarded<'a>(
        &'a self,
        specification: &VariableSpecification<'_>,
        permitted: Option<&dyn Fn(ObjectName<'_>) -> bool>,
    ) -> Option<AccessResult<'a>> {
        for report in &self.reports {
            if report.is_aggregate(specification.name) {
                let value = report.read_selection(specification.alternate_access.as_ref());
                return Some(match value {
                    None => AccessResult::Failure(OBJECT_NON_EXISTENT),
                    Some(_)
                        if permitted.is_some_and(|check| {
                            !report
                                .selection_permitted(specification.alternate_access.as_ref(), check)
                        }) =>
                    {
                        AccessResult::Failure(OBJECT_ACCESS_DENIED)
                    }
                    Some(value) => AccessResult::Success(value),
                });
            }
            if let Some(index) = report.matches(specification.name) {
                return Some(if specification.alternate_access.is_some() {
                    AccessResult::Failure(OBJECT_NON_EXISTENT)
                } else {
                    decode_data(&report.cache[index]).map_or(
                        AccessResult::Failure(OBJECT_NON_EXISTENT),
                        AccessResult::Success,
                    )
                });
            }
        }
        None
    }
    #[allow(
        clippy::too_many_lines,
        reason = "RCB attribute dispatch stages a clone before committing configuration"
    )]
    pub(super) fn write_remote(
        &mut self,
        specification: &VariableSpecification<'_>,
        value: &Data<'_>,
        owner: AssociationId,
    ) -> Result<WriteResult, FixedModelError> {
        if self
            .position(specification.name)
            .is_some_and(|i| !self.remote_writable[i])
        {
            return Ok(WriteResult::Failure(OBJECT_ACCESS_DENIED));
        }
        if let Some(result) = self.write_log(specification, value) {
            return result;
        }
        if let Some(result) = self.write_setting(specification, value, owner) {
            return result;
        }
        if let Some(result) = self.write_control(specification, value, owner) {
            return result;
        }
        let selected = self
            .reports
            .iter()
            .enumerate()
            .find_map(|(i, r)| r.matches(specification.name).map(|a| (i, a)));
        let Some((index, attribute)) = selected else {
            return self.update_local(specification, value);
        };
        // The owning transport retries the exact prepared frame before receiving
        // another operation. Direct dispatch must respect that same admission barrier.
        if self.reports[index].pending.is_some() {
            return Ok(WriteResult::Failure(OBJECT_ACCESS_DENIED));
        }
        if specification.alternate_access.is_some() {
            return Ok(WriteResult::Failure(TYPE_INCONSISTENT));
        }
        if let Some(kind) = self.report_type(specification.name)
            && !kind.accepts_value(value)
        {
            return Ok(WriteResult::Failure(TYPE_INCONSISTENT));
        }
        // Server-maintained scalars cannot implicitly reserve a BRCB or alter its cursor.
        // Indices follow ATTRIBUTES and EXTENDED, as in WireReport::field_type.
        if matches!(attribute, 4 | 6 | 11 | 14 | 16) {
            return Ok(WriteResult::Failure(OBJECT_ACCESS_DENIED));
        }
        let mut report = self.reports[index].clone();
        let buffered = report.core.engine().config().class == ReportClass::Buffered;
        if report
            .buffered
            .expires
            .is_some_and(|deadline| self.now >= deadline)
        {
            report.buffered.identity.clear();
            report.buffered.peer.clear();
            report.buffered.expires = None;
            report.buffered.reservation_seconds = 0;
        }
        if buffered
            && !report.buffered.identity.is_empty()
            && self
                .report_peers
                .get(&owner)
                .is_none_or(|(identity, _)| identity != &report.buffered.identity)
        {
            return Ok(WriteResult::Failure(OBJECT_ACCESS_DENIED));
        }
        // BRCBs have implicit ownership for configuration as well as RptEna.
        if buffered && report.core.reserve(owner).is_err() {
            return Ok(WriteResult::Failure(OBJECT_ACCESS_DENIED));
        }
        if buffered {
            if let Some((identity, address)) = self.report_peers.get(&owner) {
                report.buffered.identity.clone_from(identity);
                report.buffered.peer.clone_from(address);
            }
            report.buffered.expires = None;
        }
        if attribute >= 13 {
            let configured = if report.core.engine().is_enabled() {
                false
            } else {
                match (attribute, value) {
                    (13, Data::OctetString(bytes)) if bytes.len() == 8 => {
                        let found = report.buffered.seek(u64::from_be_bytes(
                            (*bytes).try_into().expect("eight-octet entry ID"),
                        ));
                        if !found && self.reports[index].core.owner() == Some(owner) {
                            // Only the current owner can rewind its own cursor on a missed seek.
                            report.refresh()?;
                            self.reports[index] = report;
                            return Ok(WriteResult::Failure(TYPE_INCONSISTENT));
                        }
                        found
                    }
                    (15, Data::Integer(seconds))
                        if (0..=i64::from(i16::MAX)).contains(seconds)
                            && (*seconds == 0 || self.report_peers.contains_key(&owner)) =>
                    {
                        report.buffered.reservation_seconds = i16::try_from(*seconds)
                            .map_err(|_| FixedModelError::InvalidIdentifier)?;
                        if *seconds == 0 {
                            report
                                .core
                                .release(owner)
                                .map_err(FixedModelError::Report)?;
                            report.buffered.identity.clear();
                            report.buffered.peer.clear();
                        }
                        true
                    }
                    _ => false,
                }
            };
            if !configured {
                return Ok(WriteResult::Failure(TYPE_INCONSISTENT));
            }
            self.seed_report(&mut report)?;
            report.refresh()?;
            self.reports[index] = report;
            return Ok(WriteResult::Success);
        }
        // GI can consume current values during configuration. Refresh only the
        // staged RCB so a refusal cannot reset live baselines.
        let kind = ATTRIBUTES.get(attribute).map(|(_, kind)| *kind);
        let preserve_baseline = kind == Some(A::GeneralInterrogation)
            || (kind == Some(A::ReportEnabled)
                && *value == Data::Boolean(true)
                && report.core.engine().is_enabled());
        if let Some(kind) = kind
            && kind != A::DataSet
        {
            self.refresh_report_snapshot(&mut report, !preserve_baseline)?;
        }
        let mut bytes = Vec::new();
        encode_data(value, &mut bytes).map_err(FixedModelError::Data)?;
        let configured = if attribute == ATTRIBUTES.len() {
            match value {
                Data::BitString(bits)
                    if bits.unused_bits == 6
                        && bits.bytes.len() == 2
                        && bits.bytes[0] & 0x80 == 0
                        && bits.bytes[1].trailing_zeros() >= 6
                        && (report.core.engine().config().class == ReportClass::Buffered
                            || bits.bytes[0].trailing_zeros() >= 2)
                        && report.core.owner() == Some(owner)
                        && !report.core.engine().is_enabled() =>
                {
                    if bits.bytes[0] & 0x04 != 0
                        && report_references(&report.data_set, true).is_err()
                    {
                        return Ok(WriteResult::Failure(TYPE_INCONSISTENT));
                    }
                    report.options.copy_from_slice(bits.bytes);
                    Ok(())
                }
                _ => Err(RcbError::InvalidValue(A::ReportEnabled)),
            }
        } else {
            let attr = ATTRIBUTES[attribute].1;
            if attr == A::DataSet {
                match value {
                    Data::VisibleString(name) => {
                        let name = core::str::from_utf8(name)
                            .map_err(|_| FixedModelError::InvalidIdentifier)?;
                        let data_set = self.data_sets.resolve(owner, name);
                        if let Some(set) =
                            data_set.filter(|s| s.scope == crate::data_set::DataSetScope::Static)
                        {
                            let Ok(members) = report_references(set, report.options[0] & 0x04 != 0)
                            else {
                                return Ok(WriteResult::Failure(TYPE_INCONSISTENT));
                            };
                            // Compare complete selected membership, not display references:
                            // branches/ranges can have identical labels but different access.
                            let unchanged = report.data_set == *set;
                            let result = if unchanged {
                                report.core.validate_data_set_write(owner)
                            } else {
                                report.core.bind_indexed_data_set(
                                    owner,
                                    set.reference.clone(),
                                    members.clone(),
                                )
                            };
                            if result.is_ok() && !unchanged {
                                report.members = members;
                                report.data_set = set.clone();
                                report.values = vec![Vec::new(); set.members.len()];
                                report.report_time = None;
                                report.buffered.clear();
                            }
                            result
                        } else {
                            Err(RcbError::InvalidValue(attr))
                        }
                    }
                    _ => Err(RcbError::TypeMismatch(attr)),
                }
            } else if attr == A::TriggerOptions {
                match value {
                    Data::BitString(bits)
                        if bits.unused_bits == 2
                            && bits.bytes.len() == 1
                            && bits.bytes[0] & 0x83 == 0 =>
                    {
                        let reasons = [
                            (InclusionReason::DataChange, 0x40),
                            (InclusionReason::QualityChange, 0x20),
                            (InclusionReason::DataUpdate, 0x10),
                            (InclusionReason::Integrity, 0x08),
                            (InclusionReason::GeneralInterrogation, 0x04),
                        ];
                        let internal = [TriggerOptions::from_reasons(
                            reasons
                                .into_iter()
                                .filter(|(_, mask)| bits.bytes[0] & mask != 0)
                                .map(|(reason, _)| reason),
                        )
                        .encoded_bits()];
                        bytes.clear();
                        encode_data(
                            &Data::BitString(BitString {
                                unused_bits: 3,
                                bytes: &internal,
                            }),
                            &mut bytes,
                        )
                        .map_err(FixedModelError::Data)?;
                        report.core.write_attribute(owner, attr, &bytes, self.now)
                    }
                    _ => Err(RcbError::TypeMismatch(attr)),
                }
            } else {
                report.core.write_attribute(owner, attr, &bytes, self.now)
            }
        };
        if let Err(error) = configured {
            let code = match error {
                RcbError::OwnedByAnotherAssociation | RcbError::NotOwner => OBJECT_ACCESS_DENIED,
                _ => TYPE_INCONSISTENT,
            };
            return Ok(WriteResult::Failure(code));
        }
        if attribute == 10 && matches!(value, Data::Boolean(true)) {
            report.buffered.clear();
        }
        if !buffered
            && report.core.owner() == Some(owner)
            && let Some((_, address)) = self.report_peers.get(&owner)
        {
            report.buffered.peer.clone_from(address);
        }
        if report.core.owner().is_none() {
            report.buffered.identity.clear();
            report.buffered.peer.clear();
        }
        if !preserve_baseline {
            self.seed_report(&mut report)?;
        }
        report.refresh()?;
        self.reports[index] = report;
        Ok(WriteResult::Success)
    }
    fn seed_report(&self, report: &mut WireReport) -> Result<(), FixedModelError> {
        self.refresh_report_snapshot(report, true)
    }

    fn refresh_report_snapshot(
        &self,
        report: &mut WireReport,
        reset_baseline: bool,
    ) -> Result<(), FixedModelError> {
        for (member, (reference, alternate_access)) in
            report.data_set.members_with_access().enumerate()
        {
            let spec = VariableSpecification {
                name: object_name_from_reference(reference)?,
                alternate_access,
            };
            let bytes = self.encoded_report_member(&spec)?;
            report
                .core
                .set_current_encoded(member, &bytes)
                .map_err(FixedModelError::Report)?;
            if reset_baseline {
                report.values[member] = bytes;
            }
        }
        Ok(())
    }
    fn encoded_report_member(
        &self,
        spec: &VariableSpecification<'_>,
    ) -> Result<Vec<u8>, FixedModelError> {
        let AccessResult::Success(value) = self.read_local(spec) else {
            return Err(FixedModelError::InvalidIdentifier);
        };
        let mut bytes = Vec::new();
        encode_data(&value, &mut bytes).map_err(FixedModelError::Data)?;
        Ok(bytes)
    }

    pub(super) fn sample_reports_updated(
        &mut self,
        updates: &super::events::Updates,
    ) -> Result<(), FixedModelError> {
        for index in 0..self.reports.len() {
            let report = &self.reports[index];
            let allowed = [
                InclusionReason::DataChange,
                InclusionReason::QualityChange,
                InclusionReason::DataUpdate,
            ]
            .into_iter()
            .filter(|reason| report.core.engine().config().triggers.includes(*reason))
            .fold(0, |mask, reason| mask | reason.wire_bits());
            let snapshots = report
                .data_set
                .members_with_access()
                .enumerate()
                .map(|(member, (reference, alternate_access))| {
                    let spec = VariableSpecification {
                        name: object_name_from_reference(reference)?,
                        alternate_access,
                    };
                    let bytes = self.encoded_report_member(&spec)?;
                    let previous = &report.values[member];
                    let baseline = self.report_baseline(&spec, previous, &bytes)?;
                    let mask = self.member_event_mask(&spec, previous, &baseline, updates, None)?;
                    Ok((
                        bytes,
                        baseline,
                        InclusionReason::from_change_bits(mask & allowed),
                    ))
                })
                .collect::<Result<Vec<_>, FixedModelError>>()?;
            let report = &mut self.reports[index];
            for (member, (bytes, baseline, reason)) in snapshots.into_iter().enumerate() {
                report
                    .core
                    .set_current_encoded(member, &bytes)
                    .map_err(FixedModelError::Report)?;
                if let Some(reason) = reason {
                    let value = decode_data(&bytes).map_err(FixedModelError::Data)?;
                    report
                        .core
                        .record_data(member, &value, reason, self.now)
                        .map_err(FixedModelError::Report)?;
                }
                report.values[member] = baseline;
            }
        }
        Ok(())
    }
    #[allow(
        clippy::too_many_lines,
        reason = "Keep ordered validation and publication in the same transaction"
    )]
    pub(crate) fn poll_report(
        &mut self,
        owner: AssociationId,
        now: u64,
        maximum: usize,
        mut permitted: impl FnMut(AuthorizedService, &str) -> bool,
    ) -> Result<Option<Vec<u8>>, FixedModelError> {
        self.set_time(now);
        if let Some(bytes) = self.control_output(owner, &mut permitted) {
            if bytes.len() > maximum {
                return Err(FixedModelError::ResourceLimit(
                    "prepared control notification exceeds peer PDU",
                ));
            }
            return Ok(Some(bytes));
        }
        for offset in 0..self.reports.len() {
            let index = (self.report_cursor + offset) % self.reports.len();
            let report = &mut self.reports[index];
            if report.core.owner() != Some(owner) {
                continue;
            }
            if !permitted(AuthorizedService::Report, &report.reference)
                || report.buffered.replay_schema().is_some_and(|(members, _)| {
                    members
                        .iter()
                        .any(|m| !permitted(AuthorizedService::Read, m))
                })
                || report
                    .data_set
                    .members
                    .iter()
                    .any(|m| !permitted(AuthorizedService::Read, m))
            {
                report.disconnect(owner, now);
                continue;
            }
            // Stop before producing bytes for the next transport submission.
            #[cfg(all(test, feature = "std"))]
            if report.profile_stop_after == Some(report.profile_emitted) {
                continue;
            }
            if let Some(pending) = &report.pending {
                if pending.bytes.len() > maximum {
                    return Err(FixedModelError::ResourceLimit(
                        "prepared report exceeds peer PDU",
                    ));
                }
                return Ok(Some(pending.bytes.clone()));
            }
            if !report.core.engine().is_enabled() {
                continue;
            }
            let mut cap = 1024usize;
            loop {
                // Both routes borrow retained state and stage only the emitted segment
                // plus scheduling/admission deltas. No engine or queue clone is needed.
                let (mut value, plan, replay_time, advance) =
                    if let Some((value, time, advance)) = report.buffered.prepare_next(cap) {
                        (value, None, Some(time), Some(advance))
                    } else {
                        let mut plan = report
                            .core
                            .prepare_poll(now, cap)
                            .map_err(FixedModelError::Report)?;
                        let Some(value) = plan.report.take() else {
                            // A due integrity snapshot may need its coalescing interval
                            // before any frame exists. Publish its admitted scheduling work.
                            report.core.stage_prepared(plan);
                            break;
                        };
                        (value, Some(plan), None, None)
                    };
                let stored_overflow = value.buffer_overflow || report.buffered.overflow;
                value.buffer_overflow = report
                    .buffered
                    .segmented_overflow
                    .filter(|&(id, _)| value.entry_id == Some(id))
                    .map_or(stored_overflow, |(_, overflow)| overflow);
                let segmented_overflow = value
                    .entry_id
                    .filter(|_| value.more_segments)
                    .map(|id| (id, value.buffer_overflow));
                let timestamp =
                    report.emission_timestamp(&value, replay_time, self.utc_time, now)?;
                let original_subsequence = value.subsequence_number;
                if advance.is_none() {
                    value.subsequence_number = report.buffered.fresh_subsequence(&value);
                }
                let (width, options) = report.buffered.replay_schema().map_or(
                    (report.members.len(), report.options),
                    |(members, options)| (members.len(), options),
                );
                let encoded = encode_report(
                    &value,
                    options,
                    width,
                    report.core.engine().config().class,
                    timestamp.as_ref(),
                    maximum,
                );
                value.subsequence_number = original_subsequence;
                value.buffer_overflow = stored_overflow;
                let output = match encoded {
                    Ok(Some(bytes)) => bytes,
                    Ok(None) | Err(FixedModelError::VariableAccess(openiec61850_mms::variable_access::VariableAccessError::ResourceLimitExceeded { .. }))
                        if value.entries.len() > 1 => { cap = value.entries.len().div_ceil(2); continue; },
                    Ok(None) => return Err(FixedModelError::ResourceLimit("single report member exceeds peer PDU")),
                    Err(error) => return Err(error),
                };
                let report_time = if value.more_segments { timestamp } else { None };
                let (entry_id, time) = value
                    .entry_id
                    .map_or((report.buffered.entry_id, report.buffered.time), |id| {
                        (id, timestamp.unwrap_or([0; 6]))
                    });
                let projected = plan
                    .as_ref()
                    .map(|p| p.projected_attributes(report.core.engine()));
                let cache = report.emission_cache(entry_id, time, projected)?;
                let buffered = match advance {
                    Some(advance) => BufferedEmission::Replay(advance),
                    None if value.entry_id.is_some() => BufferedEmission::Retain(value, time),
                    None => BufferedEmission::None,
                };
                let fresh = plan.is_some();
                if let Some(plan) = plan {
                    report.core.stage_prepared(plan);
                }
                report.pending = Some(PendingReport {
                    fresh,
                    cache,
                    bytes: output.clone(),
                    report_time,
                    segmented_overflow,
                    buffered,
                });
                return Ok(Some(output));
            }
        }
        Ok(None)
    }
    pub(crate) fn report_queued(&mut self, owner: AssociationId) {
        if self.control_output_queued(owner) {
            return;
        }
        let count = self.reports.len();
        for (index, report) in self.reports.iter_mut().enumerate() {
            if report.core.owner() != Some(owner) {
                continue;
            }
            if let Some(pending) = report.pending.take() {
                let continuing = report.buffered.segmented_overflow.is_some_and(|(id, _)| {
                    match &pending.buffered {
                        BufferedEmission::Replay(advance) => advance.entry_id() == id,
                        BufferedEmission::Retain(value, _) => value.entry_id == Some(id),
                        BufferedEmission::None => false,
                    }
                });
                let deferred_overflow = continuing && report.buffered.overflow;
                #[cfg(all(test, feature = "std"))]
                {
                    report.profile_emitted += 1;
                }
                if pending.fresh {
                    report.core.admit_prepared();
                }
                match pending.buffered {
                    BufferedEmission::Replay(advance) => report.buffered.commit_next(advance),
                    BufferedEmission::Retain(value, time) => {
                        report.buffered.overflow = false;
                        report.buffered.retain(value, time);
                    }
                    BufferedEmission::None => {}
                }
                report.buffered.overflow |= deferred_overflow;
                report.cache = pending.cache;
                // Process updates may overflow while either frame waits for admission.
                // Refresh the live Boolean attribute, whose encoding cannot fail.
                report.cache[11].clear();
                let _ = report
                    .core
                    .read_attribute(A::BufferOverflow, &mut report.cache[11]);
                report.report_time = pending.report_time;
                report.buffered.segmented_overflow = pending.segmented_overflow;
                self.report_cursor = (index + 1) % count;
                break;
            }
        }
    }
}
fn encode_report(
    report: &Report,
    mut options: [u8; 2],
    members: usize,
    class: ReportClass,
    timestamp: Option<&[u8; 6]>,
    maximum: usize,
) -> Result<Option<Vec<u8>>, FixedModelError> {
    use openiec61850_mms::{
        caller_ied::report::{
            CallerIedReportEncodeLimits, CallerIedReportHeader, CallerReportMember,
            ReportClass as WireClass, encode_ied_report_into, ied_report_size,
        },
        data::decode_data_borrowed,
        variable_access::BorrowedAccessResult,
    };
    if report.subsequence_number.is_some() {
        options[1] |= 0x40;
    }
    if report
        .entries
        .iter()
        .any(|entry| entry.member_index >= members)
        || (options[0] & 0x20 != 0 && timestamp.is_none())
    {
        return Err(FixedModelError::InvalidIdentifier);
    }
    let mut entries = report
        .entries
        .iter()
        .map(|entry| {
            Ok(CallerReportMember {
                index: entry.member_index,
                reference: Some(entry.member_reference.as_str()),
                value: BorrowedAccessResult::Success(
                    decode_data_borrowed(&entry.encoded_value).map_err(FixedModelError::Data)?,
                ),
                reason: Some(entry.reason.wire_bits()),
            })
        })
        .collect::<Result<Vec<_>, FixedModelError>>()?;
    entries.sort_by_key(|entry| entry.index);
    let mut inclusion = vec![0; members.div_ceil(8)];
    let entry_id = report.entry_id.unwrap_or(0).to_be_bytes();
    let header = CallerIedReportHeader {
        report_id: &report.report_id,
        class: if class == ReportClass::Unbuffered {
            WireClass::Unbuffered
        } else {
            WireClass::Buffered
        },
        options,
        sequence: Some(if class == ReportClass::Unbuffered {
            report.sequence_number & 255
        } else {
            report.sequence_number
        }),
        timestamp,
        data_set: Some(&report.data_set),
        buffer_overflow: Some(report.buffer_overflow),
        entry_id: Some(&entry_id),
        configuration_revision: Some(report.configuration_revision),
        subsequence: Some(report.subsequence_number.unwrap_or(0)),
        more_segments: options[1] & 0x40 != 0 && report.more_segments,
        member_count: members,
    };
    let limits = CallerIedReportEncodeLimits {
        maximum_members: members,
        ..Default::default()
    };
    let length = ied_report_size(header, &entries, &mut inclusion, limits)
        .map_err(FixedModelError::VariableAccess)?;
    if length > maximum {
        return Ok(None);
    }
    let mut output = vec![0; length];
    encode_ied_report_into(header, &entries, &mut inclusion, limits, &mut output)
        .map_err(FixedModelError::VariableAccess)?;
    Ok(Some(output))
}

// A DataRef must identify one scalar selection. Collection projections retain
// their base label internally and are emitted only with DataRef disabled; their
// inclusion index, not that label, identifies the original data-set member.
pub(super) fn report_references(
    set: &crate::data_set::DataSet,
    data_refs: bool,
) -> Result<Vec<String>, FixedModelError> {
    use openiec61850_mms::variable_access::AlternateAccessStep as Step;
    set.members_with_access()
        .map(|(reference, access)| {
            let mut name = reference.to_owned();
            let steps = match access {
                None => Vec::new(),
                Some(AlternateAccess::Component(c)) => vec![Step::Component(c)],
                Some(AlternateAccess::Index(i)) => vec![Step::Index(i)],
                Some(AlternateAccess::Path(path)) => path,
                _ if !data_refs => return Ok(name),
                _ => {
                    return Err(FixedModelError::DataSet(
                        DataSetError::UnsupportedReportSelection,
                    ));
                }
            };
            for step in steps {
                match step {
                    Step::Component(c) => {
                        name.push('$');
                        name.push_str(
                            core::str::from_utf8(c)
                                .map_err(|_| FixedModelError::InvalidIdentifier)?,
                        );
                    }
                    Step::Index(i) => {
                        use core::fmt::Write;
                        let _ = write!(name, "({i})");
                    }
                    _ if !data_refs => return Ok(reference.to_owned()),
                    _ => {
                        return Err(FixedModelError::DataSet(
                            DataSetError::UnsupportedReportSelection,
                        ));
                    }
                }
            }
            Ok(name)
        })
        .collect()
}

fn report_timestamp(utc: [u8; 8], now: u64, recorded: u64) -> Result<[u8; 6], FixedModelError> {
    let utc =
        super::IecUtcTime::from_octets(&utc).map_err(|_| FixedModelError::InvalidIdentifier)?;
    let unix = utc
        .unix_milliseconds_floor()
        .checked_sub(now.saturating_sub(recorded))
        .ok_or(FixedModelError::InvalidIdentifier)?;
    super::journals::binary_time(unix).ok_or(FixedModelError::InvalidIdentifier)
}
