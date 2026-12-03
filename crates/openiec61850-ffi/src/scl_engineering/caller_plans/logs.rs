//! Copied original logging declarations; no generated-code parsing or retained source pointers.
use super::{
    ARGUMENT, OpenIec61850SclCallerPlan, SMALL, boundary, read_caller_plan, region, separate,
};
use core::ptr;
use openiec61850_server::fixed_model::CallerIedPlan;
pub(crate) struct Log {
    pub text: [Vec<u8>; 5],
    pub set: usize,
    pub journal: usize,
    pub members: usize,
    pub period: u32,
    pub triggers: u32,
}
pub(crate) struct Journal {
    pub text: [Vec<u8>; 3],
}
pub(super) fn export(plan: &CallerIedPlan) -> (Vec<Log>, Vec<Journal>) {
    let journals: Vec<_> = plan
        .journals()
        .map(|j| Journal {
            text: [
                j.domain.to_vec(),
                j.item.to_vec(),
                j.variable.as_bytes().to_vec(),
            ],
        })
        .collect();
    let logs = plan
        .log_controls()
        .map(|l| {
            let journal = journals
                .iter()
                .position(|j| {
                    l.log_reference.split_once('/').is_some_and(|(d, i)| {
                        d.as_bytes() == j.text[0] && i.as_bytes() == j.text[1]
                    })
                })
                .expect("original exporter validated the source journal");
            let set = &plan.data_sets()[l.data_set];
            Log {
                text: [
                    l.domain.as_bytes().to_vec(),
                    l.logical_node.as_bytes().to_vec(),
                    l.name.as_bytes().to_vec(),
                    set.reference().as_bytes().to_vec(),
                    l.log_reference.as_bytes().to_vec(),
                ],
                set: l.data_set,
                journal,
                members: set.schemas().len(),
                period: l.integrity_period,
                triggers: u32::from(l.trigger_bits),
            }
        })
        .collect();
    (logs, journals)
}
/// Copied original supported LCB metadata; fresh targets start disabled.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850SclCallerLogInfo {
    /// Original static DataSet index.
    pub data_set: usize,
    /// Original journal catalog index.
    pub journal: usize,
    /// Complete ordered DataSet member count.
    pub members: usize,
    /// Original IntgPd milliseconds.
    pub integrity_period_ms: u32,
    /// Original logging TrgOps wire octet.
    pub trigger_options: u32,
    /// Domain/LN/LG name/DatSet/LogRef byte lengths.
    pub text_octets: [usize; 5],
}
/// Copied original journal name/tag lengths; no retained records or record schema inferred.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850SclCallerJournalInfo {
    /// Domain/item/application variable tag lengths.
    pub text_octets: [usize; 3],
}
impl OpenIec61850SclCallerPlan {
    pub(crate) fn log(
        &self,
        index: usize,
    ) -> Option<(&Log, &openiec61850_server::fixed_model::CallerDataSetPlan)> {
        let l = self.logs.get(index)?;
        Some((l, self.data_sets.get(l.set)?))
    }
    pub(crate) fn journal(&self, index: usize) -> Option<&Journal> {
        self.journals.get(index)
    }
}
/// Copy original supported LCB profile, counts and text lengths.
/// # Safety
/// Original immutable plan and aligned writable output outside every plan allocation capacity.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_caller_plan_log_info(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    out: *mut OpenIec61850SclCallerLogInfo,
) -> i32 {
    boundary(|| {
        let p = unsafe { read_caller_plan(plan)? };
        let r = region(out, 1).ok_or(ARGUMENT)?;
        if p.overlaps_storage(r.0, r.1) {
            return Err(ARGUMENT);
        }
        let (l, _) = p.log(index).ok_or(ARGUMENT)?;
        unsafe {
            out.write(OpenIec61850SclCallerLogInfo {
                data_set: l.set,
                journal: l.journal,
                members: l.members,
                integrity_period_ms: l.period,
                trigger_options: l.triggers,
                text_octets: l.text.each_ref().map(Vec::len),
            });
        }
        Ok(())
    })
}
/// Copy original journal name/tag lengths; no pointers escape.
/// # Safety
/// Original immutable plan and aligned writable output outside every plan allocation capacity.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_caller_plan_journal_info(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    out: *mut OpenIec61850SclCallerJournalInfo,
) -> i32 {
    boundary(|| {
        let p = unsafe { read_caller_plan(plan)? };
        let r = region(out, 1).ok_or(ARGUMENT)?;
        if p.overlaps_storage(r.0, r.1) {
            return Err(ARGUMENT);
        }
        let j = p.journal(index).ok_or(ARGUMENT)?;
        unsafe {
            out.write(OpenIec61850SclCallerJournalInfo {
                text_octets: j.text.each_ref().map(Vec::len),
            });
        }
        Ok(())
    })
}
/// Copy original text without terminator: kind 1 LCB fields 0 domain,1 LN,2 name,3 DatSet,4 LogRef;
/// kind 2 journal fields 0 domain,1 item,2 application variable tag. SMALL changes required only.
/// # Safety
/// Original immutable plan; writable buffer/required disjoint and outside all plan capacities.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_caller_plan_log_text(
    plan: *const OpenIec61850SclCallerPlan,
    kind: u32,
    index: usize,
    field: usize,
    out: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let p = unsafe { read_caller_plan(plan)? };
        let r = [
            region(out, capacity).ok_or(ARGUMENT)?,
            region(required, 1).ok_or(ARGUMENT)?,
        ];
        if !separate(&r) || r.iter().any(|r| p.overlaps_storage(r.0, r.1)) {
            return Err(ARGUMENT);
        }
        let text = match kind {
            1 => p.log(index).and_then(|(l, _)| l.text.get(field)),
            2 => p.journal(index).and_then(|j| j.text.get(field)),
            _ => None,
        }
        .ok_or(ARGUMENT)?;
        if capacity < text.len() {
            unsafe {
                required.write(text.len());
            }
            return Err(SMALL);
        }
        if !text.is_empty() {
            unsafe {
                ptr::copy_nonoverlapping(text.as_ptr(), out, text.len());
            }
        }
        unsafe {
            required.write(text.len());
        }
        Ok(())
    })
}
