//! Copied original report declarations, independent of generated Rust source text.
use super::{
    ARGUMENT, OpenIec61850SclCallerPlan, SMALL, boundary, read_caller_plan, region, separate,
};
use core::ptr;
use openiec61850_mms::caller_ied::report::ReportClass;
use openiec61850_server::fixed_model::CallerIedPlan;
pub(crate) struct Report {
    pub domain: Vec<u8>,
    pub node: Vec<u8>,
    pub name: Vec<u8>,
    pub id: Vec<u8>,
    pub set: usize,
    pub class: u32,
    pub revision: u32,
    pub buffer: u32,
    pub period: u32,
    pub triggers: u32,
    pub options: [u8; 2],
    pub references: Vec<Vec<u8>>,
}
pub(super) fn export(plan: &CallerIedPlan) -> Vec<Report> {
    plan.reports()
        .map(|r| Report {
            domain: r.domain.as_bytes().to_vec(),
            node: r.logical_node.as_bytes().to_vec(),
            name: r.name.as_bytes().to_vec(),
            id: r.report_id.as_bytes().to_vec(),
            set: r.data_set,
            class: match r.class {
                ReportClass::Unbuffered => 1,
                ReportClass::Buffered => 2,
            },
            revision: r.configuration_revision,
            buffer: r.buffer_time,
            period: r.integrity_period,
            triggers: u32::from(r.trigger_bits),
            options: r.options,
            references: r.references.iter().map(|s| s.as_bytes().to_vec()).collect(),
        })
        .collect()
}
/// Original report metadata; no live owner/history/sequence or source authenticity is implied.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850SclCallerReportInfo {
    /// 1 URCB, 2 BRCB.
    pub class_: u32,
    /// Original static DataSet catalog index.
    pub data_set: usize,
    /// Complete ordered source membership.
    pub members: usize,
    /// Original ConfRev.
    pub configuration_revision: u32,
    /// Original BufTm milliseconds.
    pub buffer_time_ms: u32,
    /// Original IntgPd milliseconds.
    pub integrity_period_ms: u32,
    /// TrgOps wire octet.
    pub trigger_options: u32,
    /// OptFlds wire octets.
    pub options: [u8; 2],
    /// Copied string lengths for fields domain/LN/name/RptID/DatSet.
    pub text_octets: [usize; 5],
}
impl OpenIec61850SclCallerPlan {
    pub(crate) fn report(
        &self,
        index: usize,
    ) -> Option<(
        &Report,
        &openiec61850_server::fixed_model::CallerDataSetPlan,
    )> {
        let r = self.reports.get(index)?;
        Some((r, self.data_sets.get(r.set)?))
    }
}
/// Copy one original report scalar profile/counts/string lengths. No pointers escape.
/// # Safety
/// Live immutable plan and aligned writable out outside all owned plan capacities.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_caller_plan_report_info(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    out: *mut OpenIec61850SclCallerReportInfo,
) -> i32 {
    boundary(|| {
        let p = unsafe { read_caller_plan(plan)? };
        let output = region(out, 1).ok_or(ARGUMENT)?;
        if p.overlaps_storage(output.0, output.1) {
            return Err(ARGUMENT);
        }
        let (r, set) = p.report(index).ok_or(ARGUMENT)?;
        unsafe {
            out.write(OpenIec61850SclCallerReportInfo {
                class_: r.class,
                data_set: r.set,
                members: r.references.len(),
                configuration_revision: r.revision,
                buffer_time_ms: r.buffer,
                integrity_period_ms: r.period,
                trigger_options: r.triggers,
                options: r.options,
                text_octets: [
                    r.domain.len(),
                    r.node.len(),
                    r.name.len(),
                    r.id.len(),
                    set.reference().len(),
                ],
            });
        };
        Ok(())
    })
}
/// Copy original bytes without terminator: fields 0 domain, 1 LN, 2 RCB name, 3 RptID,
/// 4 DatSet (member=0); field 5 ordered member reference. SMALL writes required only;
/// every other error preserves outputs and success leaves unused output tail untouched.
/// # Safety
/// Original immutable plan, writable buffer/required mutually disjoint and outside all plan capacities.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_caller_plan_report_copy(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    field: u32,
    member: usize,
    output: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let p = unsafe { read_caller_plan(plan)? };
        let regions = [
            region(output, capacity).ok_or(ARGUMENT)?,
            region(required, 1).ok_or(ARGUMENT)?,
        ];
        if !separate(&regions) || regions.iter().any(|r| p.overlaps_storage(r.0, r.1)) {
            return Err(ARGUMENT);
        }
        let (r, set) = p.report(index).ok_or(ARGUMENT)?;
        if field != 5 && member != 0 {
            return Err(ARGUMENT);
        }
        let bytes: &[u8] = match field {
            0 => &r.domain,
            1 => &r.node,
            2 => &r.name,
            3 => &r.id,
            4 => set.reference().as_bytes(),
            5 => r.references.get(member).ok_or(ARGUMENT)?,
            _ => return Err(ARGUMENT),
        };
        if capacity < bytes.len() {
            unsafe { required.write(bytes.len()) };
            return Err(SMALL);
        }
        if !bytes.is_empty() {
            unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len()) };
        }
        unsafe { required.write(bytes.len()) };
        Ok(())
    })
}
