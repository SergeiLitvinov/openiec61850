//! Source-only snapshots using the original materializer/static and member-reference mappers.
use super::{CallerDataSetPlan, CallerIedPlanError as E, FixedMmsModel, add};
use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use openiec61850_mms::caller_ied::report::ReportClass;
#[derive(Debug)]
pub(super) struct Report {
    pub domain: String,
    pub node: String,
    pub name: String,
    pub class: ReportClass,
    pub id: String,
    pub set: usize,
    pub revision: u32,
    pub buffer: u32,
    pub period: u32,
    pub triggers: u8,
    pub options: [u8; 2],
    pub references: Vec<String>,
}
#[derive(Debug)]
pub(super) struct Log {
    pub include_reason: bool,
    pub domain: String,
    pub node: String,
    pub name: String,
    pub set: usize,
    pub journal: String,
    pub period: u32,
    pub triggers: u8,
}
#[derive(Debug)]
pub(super) struct Journal {
    pub domain: Vec<u8>,
    pub item: Vec<u8>,
    pub variable: String,
}
fn failure() -> E {
    E::Service(super::super::StaticProcessError::UnsupportedConfiguration(
        "caller startup service metadata",
    ))
}
fn parts<'a>(domain: &'a [u8], item: &'a [u8], fc: &str) -> Result<(&'a str, &'a str, &'a str), E> {
    let domain = core::str::from_utf8(domain).map_err(|_| failure())?;
    let item = core::str::from_utf8(item).map_err(|_| failure())?;
    let mut parts = item.split('$');
    let node = parts.next().ok_or_else(failure)?;
    if parts.next() != Some(fc) {
        return Err(failure());
    }
    let name = parts.next().ok_or_else(failure)?;
    if parts.next().is_some() {
        return Err(failure());
    }
    Ok((domain, node, name))
}
#[allow(
    clippy::type_complexity,
    reason = "Three bounded source-only catalogs published together"
)]
pub(super) fn export(
    model: &FixedMmsModel,
    sets: &[CallerDataSetPlan],
    total: &mut usize,
    maximum: usize,
) -> Result<(Vec<Report>, Vec<Log>, Vec<Journal>), E> {
    let reports = export_reports(model, sets, total, maximum)?;
    let mut logs = Vec::new();
    for log in &model.logs {
        let seed = model.static_log_seed(log).map_err(E::Service)?;
        if seed.data_set.is_empty() || seed.journal.is_empty() {
            continue;
        }
        let (domain, node, name) = parts(seed.domain, seed.item, "LG")?;
        openiec61850_mms::server::CallerMmsLcbBinding {
            domain,
            logical_node: node,
            name,
            data_set: seed.data_set,
            log_reference: seed.journal,
        }
        .attribute_into(
            openiec61850_mms::server::CallerMmsLcbAttribute::Enabled,
            256,
            &mut [0; 256],
        )
        .map_err(|_| failure())?;
        let set = sets
            .iter()
            .position(|s| s.reference() == seed.data_set)
            .ok_or_else(failure)?;
        if seed.journal.is_empty()
            || !model
                .journals
                .iter()
                .any(|j| j.reference == seed.journal && j.tagged)
        {
            return Err(failure());
        }
        for size in [domain.len(), node.len(), name.len(), seed.journal.len()] {
            add(total, size, maximum)?;
        }
        logs.push(Log {
            include_reason: log.include_reason,
            domain: domain.to_string(),
            node: node.to_string(),
            name: name.to_string(),
            set,
            journal: seed.journal.to_string(),
            period: seed.period_ms,
            // Caller journals already retain the original tagged MMS value. The
            // hosted descriptor's reason-format option is not an MMS trigger.
            triggers: seed.trigger_bits & !super::super::StaticLogControl::OMIT_REASON,
        });
    }
    let journals = export_journals(model, total, maximum)?;
    Ok((reports, logs, journals))
}

fn export_journals(
    model: &FixedMmsModel,
    total: &mut usize,
    maximum: usize,
) -> Result<Vec<Journal>, E> {
    let mut journals = Vec::new();
    for journal in &model.journals {
        let (domain, item) = journal.reference.split_once('/').ok_or_else(failure)?;
        for size in [domain.len(), item.len(), journal.variable.len()] {
            add(total, size, maximum)?;
        }
        journals.push(Journal {
            domain: domain.as_bytes().to_vec(),
            item: item.as_bytes().to_vec(),
            variable: journal.variable.clone(),
        });
    }
    Ok(journals)
}

fn export_reports(
    model: &FixedMmsModel,
    sets: &[CallerDataSetPlan],
    total: &mut usize,
    maximum: usize,
) -> Result<Vec<Report>, E> {
    let mut reports = Vec::new();
    for report in &model.reports {
        let seed = report.static_seed();
        let class = match seed.class {
            crate::reporting::ReportClass::Buffered => ReportClass::Buffered,
            crate::reporting::ReportClass::Unbuffered => ReportClass::Unbuffered,
        };
        let (domain, node, name) = parts(
            seed.domain,
            seed.item,
            if class == ReportClass::Buffered {
                "BR"
            } else {
                "RP"
            },
        )?;
        openiec61850_mms::caller_ied::rcb::CallerRcbReference::new(domain, node, name, class)
            .map_err(|_| failure())?;
        openiec61850_mms::caller_ied::rcb::ReportOptions::from_wire(seed.options)
            .map_err(|_| failure())?;
        let set = sets
            .iter()
            .position(|s| s.reference() == seed.data_set)
            .ok_or_else(failure)?;
        let references = super::super::reports::report_references(
            report.bound_data_set(),
            seed.options[0] & 0x04 != 0,
        )
        .map_err(|e| E::Service(e.into()))?;
        let triggers = [
            crate::reporting::InclusionReason::DataChange,
            crate::reporting::InclusionReason::QualityChange,
            crate::reporting::InclusionReason::DataUpdate,
            crate::reporting::InclusionReason::Integrity,
            crate::reporting::InclusionReason::GeneralInterrogation,
        ]
        .into_iter()
        .filter(|r| seed.triggers.includes(*r))
        .fold(0, |bits, r| bits | r.wire_bits());
        for size in [domain.len(), node.len(), name.len(), seed.report_id.len()] {
            add(total, size, maximum)?;
        }
        for r in &references {
            add(total, r.len(), maximum)?;
        }
        reports.push(Report {
            domain: domain.to_string(),
            node: node.to_string(),
            name: name.to_string(),
            id: seed.report_id.to_string(),
            set,
            class,
            revision: seed.configuration_revision,
            buffer: u32::try_from(seed.buffer_time).map_err(|_| failure())?,
            period: u32::try_from(seed.integrity_period.unwrap_or(0)).map_err(|_| failure())?,
            triggers,
            options: seed.options,
            references,
        });
    }
    Ok(reports)
}
