//! Append freestanding producer and fresh-journal declarations to the same bounded artifact.
use super::{CallerIedPlan, Source, StaticProcessError};
impl CallerIedPlan {
    pub(super) fn producer_source(&self, out: &mut Source) -> Result<(), StaticProcessError> {
        out.push("use openiec61850_mms::server::{CallerMmsReportSeed,CallerMmsLogSeed,CallerMmsJournalSeed};\n")?;
        for (i, r) in self.reports.iter().enumerate() {
            out.line(format_args!("static REPORT_REFERENCES_{i}: &[&str] = &["))?;
            for reference in &r.references {
                out.line(format_args!("{reference:?},"))?;
            }
            out.push("];\n")?;
        }
        out.line(format_args!(
            "pub const REPORT_SEEDS: [CallerMmsReportSeed<'static>;{}] = [",
            self.reports.len()
        ))?;
        for (i, r) in self.reports.iter().enumerate() {
            out.line(format_args!("CallerMmsReportSeed{{domain:{:?},logical_node:{:?},name:{:?},class:openiec61850_mms::caller_ied::report::ReportClass::{:?},report_id:{:?},data_set_reference:{:?},data_set:DATA_SET_SEEDS[{}],references:REPORT_REFERENCES_{i},configuration_revision:{},buffer_time:{},integrity_period:{},trigger_bits:{},options:{:?}}},",r.domain,r.node,r.name,r.class,r.id,self.data_sets[r.set].reference(),r.set,r.revision,r.buffer,r.period,r.triggers,r.options))?;
        }
        out.push("];\n")?;
        out.line(format_args!(
            "pub const LOG_SEEDS: [CallerMmsLogSeed<'static>;{}] = [",
            self.logs.len()
        ))?;
        for r in &self.logs {
            out.line(format_args!("CallerMmsLogSeed{{binding:openiec61850_mms::server::CallerMmsLcbBinding{{domain:{:?},logical_node:{:?},name:{:?},data_set:{:?},log_reference:{:?}}},data_set:DATA_SET_SEEDS[{}],integrity_period:{},trigger_bits:{},metadata:openiec61850_mms::server::CallerMmsLcbMetadata{{maximum_entry_id:8,includes_date:true}}}}.with_reason_code({}),",r.domain,r.node,r.name,self.data_sets[r.set].reference(),r.journal,r.set,r.period,r.triggers,r.include_reason))?;
        }
        out.push("];\n")?;
        out.line(format_args!(
            "pub const JOURNAL_SEEDS: [CallerMmsJournalSeed<'static>;{}] = [",
            self.journals.len()
        ))?;
        for r in &self.journals {
            out.line(format_args!("CallerMmsJournalSeed{{name:ObjectName::DomainSpecific{{domain_id:&{:?},item_id:&{:?}}},variable:{:?}}},",r.domain,r.item,r.variable))?;
        }
        out.push("];\n")?;
        out.push(r#"
/// Install every fresh source journal as one table, recovering all slots on refusal.
#[allow(clippy::result_large_err, reason = "Recover all caller slot tables without allocation")]
pub fn install_journals<'slots,'memory>(
    slots: [&'slots mut [openiec61850_mms::journal::CallerJournalRecordSlot<'memory>];JOURNAL_COUNT],
    limits: [openiec61850_mms::journal::CallerJournalStoreLimits;JOURNAL_COUNT],
) -> Result<[openiec61850_mms::journal::CallerJournalStore<'static,'slots,'memory>;JOURNAL_COUNT],openiec61850_mms::server::CallerMmsJournalsStartupFailure<'slots,'memory,JOURNAL_COUNT>> {
    openiec61850_mms::server::install_caller_journals(&JOURNAL_SEEDS,slots,limits)
}
"#)?;
        out.push(r#"
/// Construct every fresh original RCB runtime as one publication, recovering all buffers on error.
/// Buffers, limits and later access policies remain application-owned.
#[allow(clippy::result_large_err, reason = "Return all original buffers without allocation")]
pub fn install_reports<'slots,'name,'memory>(
    model: &openiec61850_mms::server::CallerMmsModel<'_,'_,'_,'_>,
    lists: &openiec61850_mms::server::CallerNamedListRegistry<'_,'_>,
    buffers: [openiec61850_mms::server::CallerMmsReportChangeBuffer<'slots,'name,'memory>;REPORT_COUNT],
    limits: openiec61850_mms::server::CallerMmsProducerStartupLimits,
) -> Result<[openiec61850_mms::server::CallerMmsInstalledReport<'static,'slots,'name,'memory>;REPORT_COUNT],openiec61850_mms::server::CallerMmsReportsStartupFailure<'slots,'name,'memory,REPORT_COUNT>> {
    openiec61850_mms::server::install_caller_reports(&REPORT_SEEDS,model,lists,buffers,limits)
}
"#)?;
        out.push(r"
/// Resolve all source LCBs against exact journal identities and publish a complete fresh table.
pub fn install_logs(
    model: &openiec61850_mms::server::CallerMmsModel<'_,'_,'_,'_>,
    lists: &openiec61850_mms::server::CallerNamedListRegistry<'_,'_>,
    journals: &[openiec61850_mms::journal::CallerJournalStore<'_,'_,'_>],
    limits: openiec61850_mms::server::CallerMmsProducerStartupLimits,
) -> Result<[openiec61850_mms::server::CallerMmsInstalledLog<'static>;LOG_COUNT],openiec61850_mms::server::CallerMmsLogsStartupError> {
    openiec61850_mms::server::install_caller_logs(&LOG_SEEDS,model,lists,journals,limits)
}
")?;
        for (i, report) in self.reports.iter().enumerate() {
            out.line(format_args!(
                "pub const REPORT_{i}_MEMBER_COUNT: usize = {};",
                report.references.len()
            ))?;
            out.line(format_args!(r"
/// Bind each detached report slot to its engineered member reference in DataSet order.
pub fn report_{i}_slots(buffers: [&mut [u8]; REPORT_{i}_MEMBER_COUNT])
-> [openiec61850_mms::server::CallerMmsReportChangeSlot<'static,'_>; REPORT_{i}_MEMBER_COUNT] {{
    let mut references = REPORT_REFERENCES_{i}.iter().copied();
    buffers.map(|bytes| openiec61850_mms::server::CallerMmsReportChangeSlot::new(references.next(), bytes))
}}
"))?;
        }
        for i in 0..self.journals.len() {
            out.line(format_args!(r"
/// Attach the exact source journal {i}; retained records are refused and bytes are preserved.
pub fn install_journal_{i}<'slots,'memory>(
    slots: &'slots mut [openiec61850_mms::journal::CallerJournalRecordSlot<'memory>],
    limits: openiec61850_mms::journal::CallerJournalStoreLimits,
) -> Result<openiec61850_mms::journal::CallerJournalStore<'static,'slots,'memory>,openiec61850_mms::server::CallerMmsProducerStartupError> {{
    JOURNAL_SEEDS[{i}].install(slots,limits)
}}
"))?;
        }
        for i in 0..self.logs.len() {
            out.line(format_args!(r"
/// Install exact source LCB {i} against its actual journal; no enabling or policy is implicit.
pub fn install_log_{i}(
    model: &openiec61850_mms::server::CallerMmsModel<'_,'_,'_,'_>,
    lists: &openiec61850_mms::server::CallerNamedListRegistry<'_,'_>,
    journal: &openiec61850_mms::journal::CallerJournalStore<'_,'_,'_>,
    limits: openiec61850_mms::server::CallerMmsProducerStartupLimits,
) -> Result<openiec61850_mms::server::CallerMmsInstalledLog<'static>,openiec61850_mms::server::CallerMmsProducerStartupError> {{
    LOG_SEEDS[{i}].install(model,lists,journal,limits)
}}
"))?;
        }
        Ok(())
    }
}
