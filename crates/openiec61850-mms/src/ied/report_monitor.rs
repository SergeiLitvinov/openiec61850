//! Bounded live report delivery and automatic GI snapshot recovery on one association.
#[cfg(feature = "std")]
use super::blocking::IedError;
use super::report_data::{
    IedReport, ReportAssembler, ReportClass, ReportContinuity, ReportTracker,
};
#[cfg(feature = "std")]
use crate::client::{MmsClientError, MmsClientEvent};
#[cfg(feature = "std")]
use crate::ied::blocking::BlockingIedClient;
use crate::{
    data::BorrowedData,
    variable_access::{
        BorrowedAccessResult, BorrowedVariableAccess, ObjectName,
        information_report::{InformationReportLimits, OwnedInformationReport},
    },
};
#[cfg(feature = "std")]
use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::string::String;
#[cfg(test)]
use alloc::vec;
#[cfg(test)]
use alloc::vec::Vec;
use core::cell::RefCell;
#[cfg(feature = "std")]
use openiec61850_platform::{ByteStream, OperationContext};
#[cfg(feature = "std")]
use std::time::Duration;

/// Explicit identity and bounded data-set layout for one managed report stream.
#[derive(Clone, Debug)]
pub struct ReportMonitorConfig {
    /// Exact RptID; use a unique identity for each active RCB.
    pub report_id: String,
    /// Exact MMS data-set wire reference.
    pub data_set: String,
    /// Configured sequence width.
    pub class: ReportClass,
    /// Expected data-set member count from directory/model discovery.
    pub members: usize,
    /// Maximum segments in one report.
    pub max_segments: usize,
    /// Maximum retained encoded report bytes.
    pub max_bytes: usize,
    /// Maximum GI attempts per next_report call; prevents recovery loops.
    pub max_recoveries: usize,
}
/// A completed report; true marks a complete GI snapshot replacing uncertain continuity.
#[derive(Clone, Debug)]
pub struct ReportUpdate {
    /// Owned complete report, never an incomplete segment.
    pub report: IedReport,
    /// A complete GI snapshot established the new baseline.
    pub resynchronized: bool,
}
struct MonitorState {
    config: ReportMonitorConfig,
    assembler: ReportAssembler,
    tracker: ReportTracker,
    ready: Option<ReportUpdate>,
    needs_recovery: bool,
    awaiting_gi: bool,
    last_entry: Option<[u8; 8]>,
}
/// Single-slot delivery handle installed on one blocking adapter/association.
/// Unconsumed reports cause explicit GI recovery instead of an unbounded queue or silent loss.
/// After reconnect install a NEW monitor; only an explicitly reconciled BRCB EntryID may be reused.
#[derive(Clone)]
pub struct ReportMonitor(Rc<RefCell<MonitorState>>);
impl ReportMonitor {
    /// Construct a bounded report stream without I/O. Feed only its original association.
    /// # Errors
    /// Empty identity or invalid resource limits.
    pub(crate) fn new(
        config: ReportMonitorConfig,
        limits: InformationReportLimits,
    ) -> Result<Self, &'static str> {
        if config.report_id.is_empty()
            || config.report_id.len() > 129
            || config.data_set.is_empty()
            || config.data_set.len() > 129
            || config.members == 0
            || config.members > limits.variables.max_items
            || config.max_segments == 0
            || config.max_bytes == 0
            || config.max_recoveries == 0
        {
            return Err("invalid report monitor configuration");
        }
        Ok(ReportMonitor(Rc::new(RefCell::new(MonitorState {
            assembler: ReportAssembler::new(config.max_segments, config.max_bytes, config.members),
            tracker: ReportTracker::default(),
            config,
            ready: None,
            needs_recovery: true,
            awaiting_gi: false,
            last_entry: None,
        }))))
    }
    pub(crate) fn arm_snapshot(&self) {
        let mut state = self.0.borrow_mut();
        state.invalidate();
        state.needs_recovery = false;
        state.awaiting_gi = true;
    }
    pub(crate) fn maximum_recoveries(&self) -> usize {
        self.0.borrow().config.max_recoveries
    }
    pub(crate) fn recovery_needed(&self) -> bool {
        self.0.borrow().needs_recovery
    }
    pub(crate) fn take_snapshot(&self) -> Option<ReportUpdate> {
        let mut state = self.0.borrow_mut();
        let update = state.ready.take()?;
        state.last_entry = update.report.entry_id;
        Some(update)
    }

    /// Last consumed BRCB entry ID. Retaining it does not prove continuity after reconnect.
    pub fn last_entry_id(&self) -> Option<[u8; 8]> {
        self.0.borrow().last_entry
    }
    /// Explicitly seed a new association's monitor from the last consumed buffered report.
    /// Subscribe with that report's EntryID and the SAME configuration. A gap, changed ConfRev
    /// or BufOvfl still requests GI; the saved entry alone never proves continuous delivery.
    /// # Errors
    /// Non-buffered, incomplete or mismatched identity/layout/metadata.
    pub fn resume_from(&self, report: &IedReport) -> Result<[u8; 8], &'static str> {
        let mut state = self.0.borrow_mut();
        if state.config.class != ReportClass::Buffered
            || report.class != ReportClass::Buffered
            || report.more_segments
            || report.report_id != state.config.report_id
            || report.data_set.as_deref() != Some(state.config.data_set.as_str())
            || report.member_count != state.config.members
            || report.sequence.is_none()
            || report.configuration_revision.is_none()
            || report.buffer_overflow == Some(true)
        {
            return Err("incompatible buffered report resume point");
        }
        let entry = report.entry_id.ok_or("missing buffered entry ID")?;
        state.invalidate();
        state.tracker.observe(report);
        state.needs_recovery = false;
        state.last_entry = Some(entry);
        Ok(entry)
    }
    /// Whether a GI snapshot is needed or pending.
    pub fn needs_resynchronization(&self) -> bool {
        let state = self.0.borrow();
        state.needs_recovery || state.awaiting_gi
    }
    #[cfg(feature = "std")]
    pub(super) fn matches(&self, report_id: &str, class: ReportClass) -> bool {
        let state = self.0.borrow();
        state.config.report_id == report_id && state.config.class == class
    }
    pub(crate) fn ingest(&self, raw: &OwnedInformationReport) -> bool {
        let borrowed = raw.as_core();
        if borrowed.variables
            != BorrowedVariableAccess::VariableListName(ObjectName::VmdSpecific(b"RPT"))
        {
            return false;
        }
        let mut state = self.0.borrow_mut();
        if !matches!(borrowed.results.iter().next(), Some(BorrowedAccessResult::Success(BorrowedData::VisibleString(id)))
            if id == state.config.report_id.as_bytes())
        {
            return false;
        }
        if state.needs_recovery {
            return true;
        }
        let wire_bytes = raw.encoded_len();
        if state.assembler.admitted_wire_bytes(wire_bytes).is_err() {
            state.invalidate();
            return true;
        }
        let report = match IedReport::decode_core(
            borrowed,
            wire_bytes,
            state.config.class,
            state.config.members,
        )
        .and_then(|report| state.assembler.push(report))
        {
            Ok(Some(report)) => report,
            Ok(None) => return true,
            Err(_) => {
                state.invalidate();
                return true;
            }
        };
        if report.data_set.as_deref() != Some(state.config.data_set.as_str())
            || report.member_count != state.config.members
            || report.sequence.is_none()
            || report.configuration_revision.is_none()
        {
            state.invalidate();
            return true;
        }
        if state.awaiting_gi {
            // No protocol request ID exists for GI reports. Correlate identity, full layout and
            // explicit GI reasons; this is an observed snapshot, not proof of a unique GI request.
            if report.members.len() != state.config.members
                || !report
                    .members
                    .iter()
                    .all(|member| member.reason.is_some_and(|reason| reason & 4 != 0))
            {
                return true;
            }
            state.tracker.reset();
            state.tracker.observe(&report);
            state.awaiting_gi = false;
            state.needs_recovery = false;
            state.ready = Some(ReportUpdate {
                report,
                resynchronized: true,
            });
            return true;
        }
        if state.ready.is_some() || state.tracker.observe(&report) != ReportContinuity::Continuous {
            state.invalidate();
        } else {
            state.ready = Some(ReportUpdate {
                report,
                resynchronized: false,
            });
        }
        true
    }
}
impl MonitorState {
    fn invalidate(&mut self) {
        self.assembler.reset();
        self.tracker.reset();
        self.ready = None;
        self.needs_recovery = true;
        self.awaiting_gi = false;
    }
}
#[cfg(feature = "std")]
impl<S: ByteStream> BlockingIedClient<'_, S> {
    /// Install a managed report stream before subscribing. Chain unrelated reports to the
    /// previously installed handler; matching reports occupy at most one bounded delivery slot.
    /// Configure SqNum, reason, DatSet, ConfRev and GI trigger on the RCB. The subscription's
    /// next_report method issues GI on first observation, gaps, overflow or local slot overflow.
    /// # Errors
    /// Invalid bounds/identity or report opt-in outside Ready state.
    pub fn monitor_reports(
        &mut self,
        config: ReportMonitorConfig,
        limits: InformationReportLimits,
    ) -> Result<ReportMonitor, IedError<S::Error>> {
        if self.monitor_active {
            return Err(IedError::Invalid(
                "replace the existing monitor with on_report before installing another",
            ));
        }
        let monitor = ReportMonitor::new(config, limits).map_err(IedError::Invalid)?;
        self.client.mms_mut().enable_information_reports(limits)?;
        self.monitor_active = true;
        let target = monitor.clone();
        let mut previous = self.reports.take();
        self.reports = Some(Box::new(move |report| {
            if !target.ingest(&report)
                && let Some(handler) = &mut previous
            {
                handler(report);
            }
        }));
        Ok(monitor)
    }
    pub(super) fn next_monitored_report(
        &mut self,
        monitor: &ReportMonitor,
        context: OperationContext<'_>,
        mut gi: impl FnMut(&mut Self, OperationContext<'_>) -> Result<(), IedError<S::Error>>,
    ) -> Result<ReportUpdate, IedError<S::Error>> {
        let result = (|| {
            let mut recoveries = 0usize;
            loop {
                context.checkpoint().map_err(MmsClientError::Stopped)?;
                {
                    let mut state = monitor.0.borrow_mut();
                    if let Some(update) = state.ready.take() {
                        state.last_entry = update.report.entry_id;
                        return Ok(update);
                    }
                }
                let recover = monitor.0.borrow().needs_recovery;
                if recover {
                    {
                        let mut state = monitor.0.borrow_mut();
                        if recoveries >= state.config.max_recoveries {
                            return Err(IedError::Invalid("report recovery budget exhausted"));
                        }
                        recoveries += 1;
                        state.invalidate();
                        state.needs_recovery = false;
                        state.awaiting_gi = true;
                    }
                    // Capture is already armed: a GI report arriving before Write acknowledgement
                    // goes through the same inline monitor, without being lost or treated as an ack.
                    gi(self, context)?;
                    continue;
                }
                match self.client.poll(context, context.now_ms())? {
                    MmsClientEvent::Progress => {}
                    MmsClientEvent::WouldBlock => std::thread::sleep(Duration::from_millis(1)),
                    MmsClientEvent::InformationReport(report) => {
                        let Some(handler) = &mut self.reports else {
                            return Err(IedError::Invalid("report monitor detached"));
                        };
                        handler(report);
                    }
                    _ => return Err(IedError::Invalid("unexpected report delivery event")),
                }
            }
        })();
        if result.is_err() {
            monitor.0.borrow_mut().invalidate();
            self.client.disconnect();
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        BitString,
        data::Data,
        variable_access::information_report::{InformationReport, encode_information_report},
        variable_access::{AccessResult, VariableAccess},
    };
    fn monitor() -> ReportMonitor {
        ReportMonitor(Rc::new(RefCell::new(MonitorState {
            config: ReportMonitorConfig {
                report_id: "r".into(),
                data_set: "LD/LN$ds".into(),
                class: ReportClass::Buffered,
                members: 2,
                max_segments: 8,
                max_bytes: 4096,
                max_recoveries: 2,
            },
            assembler: ReportAssembler::new(8, 4096, 2),
            tracker: ReportTracker::default(),
            ready: None,
            needs_recovery: false,
            awaiting_gi: true,
            last_entry: None,
        })))
    }
    fn report(sequence: u16, gi: bool, overflow: bool) -> OwnedInformationReport {
        report_part(sequence, gi, overflow, None)
    }
    fn report_part(
        sequence: u16,
        gi: bool,
        overflow: bool,
        segment: Option<(u16, bool)>,
    ) -> OwnedInformationReport {
        let id = sequence.to_be_bytes();
        let entry = [0, 0, 0, 0, 0, 0, id[0], id[1]];
        let reason = if gi { [4] } else { [0x40] };
        let options = [0x5b, if segment.is_some() { 0xc0 } else { 0x80 }];
        let mut values = vec![
            Data::VisibleString(b"r"),
            Data::BitString(BitString {
                unused_bits: 6,
                bytes: &options,
            }),
            Data::Unsigned(u64::from(sequence)),
            Data::VisibleString(b"LD/LN$ds"),
            Data::Boolean(overflow),
            Data::OctetString(&entry),
            Data::Unsigned(1),
        ];
        let (inclusion, members) = match segment {
            Some((number, more)) => {
                values.push(Data::Unsigned(u64::from(number)));
                values.push(Data::Boolean(more));
                if number == 0 {
                    (&[0x80][..], &[true][..])
                } else {
                    (&[0x40][..], &[false][..])
                }
            }
            None => (&[0xc0][..], &[true, false][..]),
        };
        values.push(Data::BitString(BitString {
            unused_bits: 6,
            bytes: inclusion,
        }));
        values.extend(members.iter().copied().map(Data::Boolean));
        values.extend(members.iter().map(|_| {
            Data::BitString(BitString {
                unused_bits: 2,
                bytes: &reason,
            })
        }));
        let mut bytes = Vec::new();
        encode_information_report(
            &InformationReport {
                variables: VariableAccess::VariableListName(ObjectName::VmdSpecific(b"RPT")),
                results: values.into_iter().map(AccessResult::Success).collect(),
            },
            InformationReportLimits::default(),
            &mut bytes,
        )
        .unwrap();
        OwnedInformationReport::decode(&bytes, InformationReportLimits::default()).unwrap()
    }
    #[test]
    fn gi_requires_data_and_gap_overflow_and_full_slot_require_recovery() {
        let monitor = monitor();
        assert!(monitor.ingest(&report(0, false, false)));
        assert!(monitor.0.borrow().ready.is_none());
        assert!(monitor.ingest(&report(1, true, false)));
        let snapshot = monitor.0.borrow_mut().ready.take().unwrap();
        assert!(snapshot.resynchronized);
        assert!(!monitor.needs_resynchronization());
        monitor.ingest(&report(2, false, false));
        assert!(!monitor.0.borrow_mut().ready.take().unwrap().resynchronized);
        monitor.ingest(&report(4, false, false));
        assert!(monitor.needs_resynchronization());
        monitor.resume_from(&snapshot.report).unwrap();
        monitor.ingest(&report(2, false, true));
        assert!(monitor.needs_resynchronization());
        monitor.resume_from(&snapshot.report).unwrap();
        monitor.ingest(&report(2, false, false));
        monitor.ingest(&report(3, false, false));
        assert!(monitor.needs_resynchronization());
        assert!(monitor.0.borrow().ready.is_none());
    }
    #[test]
    fn slot_overflow_keeps_last_delivered_entry_until_recovery_is_consumed() {
        let monitor = monitor();
        assert!(monitor.ingest(&report(1, true, false)));
        assert!(monitor.take_snapshot().unwrap().resynchronized);
        let delivered = Some(1u64.to_be_bytes());
        assert_eq!(monitor.last_entry_id(), delivered);

        assert!(monitor.ingest(&report(2, false, false)));
        assert!(monitor.ingest(&report(3, false, false)));
        assert!(monitor.needs_resynchronization());
        assert!(monitor.take_snapshot().is_none());
        assert_eq!(monitor.last_entry_id(), delivered);

        monitor.arm_snapshot();
        assert!(monitor.ingest(&report(4, false, false)));
        assert!(monitor.take_snapshot().is_none());
        assert!(monitor.ingest(&report(5, true, false)));
        assert_eq!(monitor.last_entry_id(), delivered);
        assert!(monitor.take_snapshot().unwrap().resynchronized);
        assert_eq!(monitor.last_entry_id(), Some(5u64.to_be_bytes()));
        assert!(monitor.ingest(&report(6, false, false)));
        assert!(!monitor.take_snapshot().unwrap().resynchronized);
        assert_eq!(monitor.last_entry_id(), Some(6u64.to_be_bytes()));
    }

    #[test]
    fn lost_segment_preserves_consumed_entry_until_complete_gi_is_consumed() {
        let monitor = monitor();
        assert!(monitor.ingest(&report(1, true, false)));
        assert!(monitor.take_snapshot().unwrap().resynchronized);
        let previous = Some(1u64.to_be_bytes());
        assert!(monitor.ingest(&report_part(2, false, false, Some((0, true)))));
        assert!(monitor.take_snapshot().is_none());
        assert!(monitor.ingest(&report_part(2, false, false, Some((2, false)))));
        assert!(monitor.needs_resynchronization());
        assert_eq!(monitor.last_entry_id(), previous);
        assert!(monitor.ingest(&report_part(2, false, false, Some((1, false)))));
        assert!(monitor.take_snapshot().is_none());

        monitor.arm_snapshot();
        assert!(monitor.ingest(&report_part(3, true, false, Some((0, true)))));
        assert!(monitor.take_snapshot().is_none());
        assert!(monitor.ingest(&report_part(3, true, false, Some((1, false)))));
        assert_eq!(monitor.last_entry_id(), previous);
        let update = monitor.take_snapshot().unwrap();
        assert!(update.resynchronized);
        assert_eq!(update.report.members.len(), 2);
        assert_eq!(monitor.last_entry_id(), Some(3u64.to_be_bytes()));
        assert!(!monitor.needs_resynchronization());
    }

    #[test]
    fn segmented_snapshot_obeys_exact_aggregate_wire_budget() {
        let head = report_part(3, true, false, Some((0, true)));
        let tail = report_part(3, true, false, Some((1, false)));
        let exact = head.encoded_len() + tail.encoded_len();
        for budget in [exact - 1, exact] {
            let monitor = monitor();
            monitor.0.borrow_mut().assembler = ReportAssembler::new(2, budget, 2);
            assert!(monitor.ingest(&head));
            assert!(monitor.take_snapshot().is_none());
            assert!(monitor.ingest(&tail));
            assert_eq!(monitor.needs_resynchronization(), budget < exact);
            let result = monitor.take_snapshot();
            assert_eq!(result.is_some(), budget == exact);
            assert_eq!(
                monitor.last_entry_id(),
                (budget == exact).then_some(3u64.to_be_bytes())
            );
        }
    }

    #[test]
    fn buffered_resume_wraps_sequence_and_rejects_wrong_identity() {
        let monitor = monitor();
        monitor.ingest(&report(u16::MAX, true, false));
        let mut snapshot = monitor.0.borrow_mut().ready.take().unwrap().report;
        monitor.resume_from(&snapshot).unwrap();
        monitor.ingest(&report(0, false, false));
        assert!(!monitor.0.borrow_mut().ready.take().unwrap().resynchronized);
        snapshot.report_id = "other".into();
        assert!(monitor.resume_from(&snapshot).is_err());
    }
}
