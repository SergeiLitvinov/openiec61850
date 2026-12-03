//! Bounded typed report assembly driven by the application's raw report callback.
use super::{
    AccessResult, Data, OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OPENIEC61850_STATUS_MALFORMED_INPUT, OpenIec61850Bytes, boundary, bytes, encode_data, handle,
    mem, output, ranges_overlap, text,
};
use openiec61850_mms::{
    ied::report_data::{IedReport, ReportAssembler, ReportClass, ReportContinuity, ReportTracker},
    runner::ReadResult,
    variable_access::information_report::{InformationReportLimits, OwnedInformationReport},
};
/// One association's explicit report stream. Reset on reconnect; no queue or network I/O.
pub struct OpenIec61850ReportMonitor {
    id: String,
    dataset: String,
    class: ReportClass,
    members: usize,
    assembler: ReportAssembler,
    tracker: ReportTracker,
    recovery: bool,
    resynchronized: bool,
    slot: Option<std::sync::Arc<()>>,
    report: Option<IedReport>,
    encoded: Vec<Vec<u8>>,
}
pub(super) fn retained_report(monitor: &OpenIec61850ReportMonitor) -> Result<&IedReport, i32> {
    monitor
        .report
        .as_ref()
        .ok_or(OPENIEC61850_STATUS_INVALID_STATE)
}
pub(super) fn retained_update(
    monitor: &OpenIec61850ReportMonitor,
) -> Result<(&IedReport, bool, std::sync::Arc<()>), i32> {
    if monitor.recovery {
        return Err(OPENIEC61850_STATUS_INVALID_STATE);
    }
    Ok((
        retained_report(monitor)?,
        monitor.resynchronized,
        monitor
            .slot
            .as_ref()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?
            .clone(),
    ))
}
pub(super) fn snapshot(
    update: openiec61850_mms::ied::report_monitor::ReportUpdate,
) -> Result<OpenIec61850ReportMonitor, i32> {
    let report = update.report;
    let mut encoded = Vec::with_capacity(report.members.len());
    for member in &report.members {
        let mut value = Vec::new();
        if let ReadResult::Success(data) = &member.value {
            encode_data(&data.as_borrowed(), &mut value)
                .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
        }
        encoded.push(value);
    }
    let mut tracker = ReportTracker::default();
    tracker.observe(&report);
    Ok(OpenIec61850ReportMonitor {
        id: report.report_id.clone(),
        dataset: report
            .data_set
            .clone()
            .ok_or(OPENIEC61850_STATUS_MALFORMED_INPUT)?,
        class: report.class,
        members: report.member_count,
        assembler: ReportAssembler::new(64, 1024 * 1024, report.member_count),
        tracker,
        recovery: false,
        resynchronized: update.resynchronized,
        slot: Some(std::sync::Arc::new(())),
        report: Some(report),
        encoded,
    })
}
/// Borrowed typed included member; valid until next feed/reset/destroy.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ReportMember {
    /// Original data-set index.
    pub index: usize,
    /// Complete Data BER for success, empty for access failure.
    pub value: OpenIec61850Bytes,
    /// 1 on access failure, whose code is in access_error.
    pub failed: u8,
    /// Raw MMS access error integer.
    pub access_error: i64,
    /// Whether reference was present.
    pub has_reference: u8,
    /// Exact reference bytes.
    pub reference: OpenIec61850Bytes,
    /// Whether inclusion reason is present.
    pub has_reason: u8,
    /// Preserved reason bits.
    pub reason: u8,
}
/// Completed report metadata; flags preserve optional presence.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ReportMetadata {
    /// Bit 0 sequence,1 timestamp,2 entry ID,3 configuration revision,4 overflow present.
    pub flags: u32,
    /// Sequence number under the configured class.
    pub sequence: u16,
    /// Exact binary time.
    pub timestamp: [u8; 6],
    /// Exact buffered entry ID.
    pub entry_id: [u8; 8],
    /// Configuration revision.
    pub configuration_revision: u32,
    /// Boolean peer overflow, only meaningful if flag 4.
    pub overflow: u8,
    /// Number of included members.
    pub included: usize,
    /// 1 if application needs a complete GI snapshot before trusting incremental state.
    pub needs_recovery: u8,
}
/// Configure one exact RptID/data-set, class 0=unbuffered,1=buffered and member count 1..4096.
/// One bounded report slot, at most 64 segments and 1 MiB retained wire data.
/// # Safety
/// Readable spans, aligned disjoint writable out.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_monitor_create(
    id: OpenIec61850Bytes,
    dataset: OpenIec61850Bytes,
    class: u32,
    members: usize,
    out: *mut *mut OpenIec61850ReportMonitor,
) -> i32 {
    boundary(|| {
        let id = unsafe { text(id, 129)? };
        let dataset = unsafe { text(dataset, 129)? };
        if id.is_empty() || dataset.is_empty() || !(1..=4096).contains(&members) {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let class = match class {
            0 => ReportClass::Unbuffered,
            1 => ReportClass::Buffered,
            _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
        };
        unsafe {
            output(
                out,
                OpenIec61850ReportMonitor {
                    id,
                    dataset,
                    class,
                    members,
                    assembler: ReportAssembler::new(64, 1024 * 1024, members),
                    tracker: ReportTracker::default(),
                    recovery: true,
                    resynchronized: false,
                    slot: None,
                    report: None,
                    encoded: Vec::new(),
                },
            )
        }
    })
}
/// Feed a complete raw MMS InformationReport. disposition 0=unrelated,1=partial,2=complete,
/// 3=complete but needs GI recovery,4=complete GI recovered baseline. No automatic RCB writes.
/// Wrong identity is ignored; malformed/mismatched matching data invalidates continuity.
/// The application must consume a complete slot before feeding the next report; every feed
/// invalidates previously borrowed spans. Reconnect requires reset, not blind entry-ID reuse.
/// # Safety
/// Exclusive live monitor, readable raw span and aligned disjoint writable disposition.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_monitor_feed(
    monitor: *mut OpenIec61850ReportMonitor,
    raw: OpenIec61850Bytes,
    disposition: *mut u32,
) -> i32 {
    boundary(|| {
        if disposition.is_null()
            || !disposition.is_aligned()
            || ranges_overlap(
                monitor.cast(),
                mem::size_of::<OpenIec61850ReportMonitor>(),
                disposition.cast(),
                mem::size_of::<u32>(),
            )
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let raw = unsafe { bytes(raw, 65000)? };
        let monitor = unsafe { handle(monitor)? };
        if monitor.report.is_some() {
            monitor.recovery = true;
        }
        monitor.report = None;
        monitor.resynchronized = false;
        monitor.slot = None;
        monitor.encoded.clear();
        let result = (|| {
            let raw = OwnedInformationReport::decode(&raw, InformationReportLimits::default())
                .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
            // Check RptID before interpreting class-dependent optional fields of unrelated reports.
            let borrowed = raw.as_borrowed();
            if !matches!(borrowed.results.first(),Some(AccessResult::Success(Data::VisibleString(id))) if *id==monitor.id.as_bytes())
            {
                return Ok(0);
            }
            let decoded = IedReport::decode(&raw, monitor.class, monitor.members)
                .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
            if decoded.member_count != monitor.members
                || decoded.data_set.as_deref() != Some(monitor.dataset.as_str())
            {
                return Err(OPENIEC61850_STATUS_MALFORMED_INPUT);
            }
            let Some(report) = monitor
                .assembler
                .push(decoded)
                .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?
            else {
                return Ok(1);
            };
            let continuity = monitor.tracker.observe(&report);
            if continuity != ReportContinuity::Continuous {
                monitor.recovery = true;
            }
            let complete_gi = report.members.len() == monitor.members
                && report.sequence.is_some()
                && report.configuration_revision.is_some()
                && report.buffer_overflow != Some(true)
                && report
                    .members
                    .iter()
                    .all(|member| member.reason.is_some_and(|reason| reason & 4 != 0));
            let recovered = monitor.recovery && complete_gi;
            if recovered {
                monitor.recovery = false;
            }
            for member in &report.members {
                let mut encoded = Vec::new();
                if let ReadResult::Success(value) = &member.value {
                    encode_data(&value.as_borrowed(), &mut encoded)
                        .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
                }
                monitor.encoded.push(encoded);
            }
            monitor.report = Some(report);
            monitor.resynchronized = recovered;
            monitor.slot = Some(std::sync::Arc::new(()));
            Ok(if recovered {
                4
            } else if monitor.recovery {
                3
            } else {
                2
            })
        })();
        match result {
            Ok(value) => {
                unsafe { disposition.write(value) };
                Ok(())
            }
            Err(error) => {
                monitor.assembler.reset();
                monitor.tracker.reset();
                monitor.recovery = true;
                monitor.resynchronized = false;
                monitor.slot = None;
                monitor.report = None;
                monitor.encoded.clear();
                Err(error)
            }
        }
    })
}
/// Copy metadata of the current complete report, without network I/O.
/// # Safety
/// Exclusive monitor and aligned writable output disjoint from all monitor-owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_monitor_metadata(
    monitor: *mut OpenIec61850ReportMonitor,
    out: *mut OpenIec61850ReportMetadata,
) -> i32 {
    boundary(|| {
        if out.is_null()
            || !out.is_aligned()
            || ranges_overlap(
                monitor.cast(),
                mem::size_of::<OpenIec61850ReportMonitor>(),
                out.cast(),
                mem::size_of::<OpenIec61850ReportMetadata>(),
            )
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let monitor = unsafe { handle(monitor)? };
        let report = monitor
            .report
            .as_ref()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let value = OpenIec61850ReportMetadata {
            flags: u32::from(report.sequence.is_some())
                | (u32::from(report.timestamp.is_some()) << 1)
                | (u32::from(report.entry_id.is_some()) << 2)
                | (u32::from(report.configuration_revision.is_some()) << 3)
                | (u32::from(report.buffer_overflow.is_some()) << 4),
            sequence: report.sequence.unwrap_or(0),
            timestamp: report.timestamp.unwrap_or([0; 6]),
            entry_id: report.entry_id.unwrap_or([0; 8]),
            configuration_revision: report.configuration_revision.unwrap_or(0),
            overflow: u8::from(report.buffer_overflow.unwrap_or(false)),
            included: report.members.len(),
            needs_recovery: u8::from(monitor.recovery),
        };
        unsafe { out.write(value) };
        Ok(())
    })
}
/// Borrow included member by included-list position; member.index preserves original dataset position.
/// # Safety
/// Exclusive monitor and disjoint aligned output. Returned spans are read-only and expire on feed/reset/destroy.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_monitor_member(
    monitor: *mut OpenIec61850ReportMonitor,
    index: usize,
    out: *mut OpenIec61850ReportMember,
) -> i32 {
    boundary(|| {
        if out.is_null()
            || !out.is_aligned()
            || ranges_overlap(
                monitor.cast(),
                mem::size_of::<OpenIec61850ReportMonitor>(),
                out.cast(),
                mem::size_of::<OpenIec61850ReportMember>(),
            )
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let monitor = unsafe { handle(monitor)? };
        let report = monitor
            .report
            .as_ref()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let member = report
            .members
            .get(index)
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let encoded = monitor
            .encoded
            .get(index)
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let reference = member.reference.as_deref().unwrap_or("").as_bytes();
        let (failed, access_error) = match member.value {
            ReadResult::Failure(error) => (1, error),
            ReadResult::Success(_) => (0, 0),
        };
        unsafe {
            out.write(OpenIec61850ReportMember {
                index: member.index,
                value: OpenIec61850Bytes {
                    data: encoded.as_ptr(),
                    length: encoded.len(),
                },
                failed,
                access_error,
                has_reference: u8::from(member.reference.is_some()),
                reference: OpenIec61850Bytes {
                    data: reference.as_ptr(),
                    length: reference.len(),
                },
                has_reason: u8::from(member.reason.is_some()),
                reason: member.reason.unwrap_or(0),
            });
        };
        Ok(())
    })
}
/// Invalidate all report/continuity state on reconnect or application-detected loss.
/// # Safety
/// Exclusive live monitor.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_monitor_reset(
    monitor: *mut OpenIec61850ReportMonitor,
) -> i32 {
    boundary(|| {
        let m = unsafe { handle(monitor)? };
        m.assembler.reset();
        m.tracker.reset();
        m.recovery = true;
        m.resynchronized = false;
        m.slot = None;
        m.report = None;
        m.encoded.clear();
        Ok(())
    })
}
/// Destroy monitor. No network writes or implicit RCB release. Null allowed.
/// # Safety
/// Unique live handle; no active callbacks or borrowed spans.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_monitor_destroy(
    monitor: *mut OpenIec61850ReportMonitor,
) {
    if !monitor.is_null() {
        drop(unsafe { Box::from_raw(monitor) });
    }
}

/// Acknowledge consumption of the current slot before another feed. No RCB or network action.
/// # Safety
/// Exclusive monitor; all borrowed member spans cease to be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_monitor_consume(
    monitor: *mut OpenIec61850ReportMonitor,
) -> i32 {
    boundary(|| {
        let m = unsafe { handle(monitor)? };
        if m.report.take().is_none() {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        m.resynchronized = false;
        m.slot = None;
        m.encoded.clear();
        Ok(())
    })
}
