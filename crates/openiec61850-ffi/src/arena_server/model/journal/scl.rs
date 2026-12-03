//! Fresh original journal construction with separately retained source identity/tag.
use super::{
    JournalState, ObjectName, OpenIec61850ArenaJournalCheckpointRecord,
    OpenIec61850ArenaJournalStoreConfig, OpenIec61850ArenaJournalStoreLayout, c_void, mem,
    openiec61850_arena_journal_store_init, openiec61850_arena_journal_store_layout,
    openiec61850_arena_journal_store_restore, ptr, read_state,
};
use crate::source_identity::Origin;
use crate::{
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL as SMALL, OPENIEC61850_STATUS_INVALID_ARGUMENT as ARG,
    OPENIEC61850_STATUS_INVALID_STATE as STATE, OpenIec61850ArenaListName,
    OpenIec61850SclEngineering,
    abi_support::boundary,
    abi_support::{region, separate},
};
#[cfg(feature = "hosted")]
use crate::{OpenIec61850SclCallerPlan, scl_engineering::read_caller_plan};
use openiec61850_mms::server::CallerMmsJournalSeed;
mod plan;
pub use plan::*;
const MAGIC: u64 = 0x6185_0a00_1065_0001;
#[repr(C)]
struct Source {
    magic: u64,
    length: usize,
    journal: usize,
    journal_length: usize,
    namespace: u64,
    index: usize,
    origin: Option<Origin>,
    plan_origin: Option<Origin>,
    text: [[u8; 256]; 3],
    lengths: [usize; 3],
}
/// Independent original journal/checkpoint extents; no record storage is hidden in the source token.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaSclJournalLayout {
    /// Existing native journal storage.
    pub journal: OpenIec61850ArenaJournalStoreLayout,
    /// Separately owned source checkpoint bytes.
    pub source_bytes: usize,
    /// Source checkpoint base alignment.
    pub source_alignment: usize,
}
unsafe fn source<'a>(p: *const c_void, n: usize) -> Result<&'a Source, i32> {
    if n < mem::size_of::<Source>()
        || !p.addr().is_multiple_of(mem::align_of::<Source>())
        || region(p.cast::<u8>(), n).is_none()
    {
        return Err(ARG);
    }
    if unsafe { p.cast::<u64>().read() } != MAGIC {
        return Err(STATE);
    }
    let s = unsafe { &*p.cast::<Source>() };
    if s.length != n {
        return Err(STATE);
    }
    Ok(s)
}
fn texts(
    p: plan::Plan<'_>,
    c: OpenIec61850ArenaJournalStoreConfig,
) -> Result<([[u8; 256]; 3], [usize; 3]), i32> {
    let fields = unsafe { p.fields()? };
    let variable = core::str::from_utf8(fields[2]).map_err(|_| ARG)?;
    CallerMmsJournalSeed {
        name: ObjectName::DomainSpecific {
            domain_id: fields[0],
            item_id: fields[1],
        },
        variable,
    }
    .validate_variable(c.page.maximum_text)
    .map_err(|_| ARG)?;
    let mut copied = [[0; 256]; 3];
    let lengths = fields.map(<[u8]>::len);
    for (input, out) in fields.iter().zip(&mut copied) {
        if input.len() > out.len() {
            return Err(ARG);
        }
        out[..input.len()].copy_from_slice(input);
    }
    Ok((copied, lengths))
}
/// Query existing journal storage and source checkpoint against the original declaration.
/// Record encoding/quotas are explicit caller resources; source metadata infers no clock/EntryID.
/// # Safety
/// Original immutable plan and aligned writable out outside all plan allocation capacities.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_arena_scl_journal_layout(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    config: OpenIec61850ArenaJournalStoreConfig,
    out: *mut OpenIec61850ArenaSclJournalLayout,
) -> i32 {
    let p = match unsafe { read_caller_plan(plan) } {
        Ok(p) => p,
        Err(e) => return e,
    };
    unsafe { journal_layout(plan::Plan::Hosted(p, index), config, out) }
}
unsafe fn journal_layout(
    p: plan::Plan<'_>,
    config: OpenIec61850ArenaJournalStoreConfig,
    out: *mut OpenIec61850ArenaSclJournalLayout,
) -> i32 {
    boundary(|| {
        let r = region(out, 1).ok_or(ARG)?;
        unsafe { p.validate(&[r])? };
        texts(p, config)?;
        let mut journal = OpenIec61850ArenaJournalStoreLayout::default();
        let status = unsafe { openiec61850_arena_journal_store_layout(config, &raw mut journal) };
        if status != 0 {
            return Err(status);
        }
        unsafe {
            out.write(OpenIec61850ArenaSclJournalLayout {
                journal,
                source_bytes: mem::size_of::<Source>(),
                source_alignment: mem::align_of::<Source>(),
            });
        }
        Ok(())
    })
}
/// Install a fresh empty original journal and copied source/tag checkpoint without allocation.
/// Both initial prefixes must be zero; no restored history, callback, ID generator or I/O starts.
/// Failure leaves both regions inactive; inactive bytes may change. Plan/graph may be freed
/// after success. The explicit nonzero namespace must be unique for this journal lifetime.
/// # Safety
/// Original immutable plan; queried exclusive aligned journal/source regions, pairwise disjoint
/// and outside every plan allocation capacity. Keep both stable/serialized until separate deinit.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_arena_scl_journal_init(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    config: OpenIec61850ArenaJournalStoreConfig,
    namespace: u64,
    journal: *mut c_void,
    journal_length: usize,
    checkpoint: *mut c_void,
    checkpoint_length: usize,
) -> i32 {
    let p = match unsafe { read_caller_plan(plan) } {
        Ok(p) => p,
        Err(e) => return e,
    };
    unsafe {
        journal_init(
            plan::Plan::Hosted(p, index),
            config,
            namespace,
            journal,
            journal_length,
            checkpoint,
            checkpoint_length,
            None,
        )
    }
}
/// Restore a retained journal and bind it to the original hosted SCL plan and index.
/// The application verifies that the records and namespace belong to that declaration.
/// Failure leaves both output regions inactive.
/// # Safety
/// Same requirements as journal init. The readable record array and encoded spans
/// must remain immutable and outside both output regions during this call.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_arena_scl_journal_restore(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    config: OpenIec61850ArenaJournalStoreConfig,
    namespace: u64,
    journal: *mut c_void,
    journal_length: usize,
    checkpoint: *mut c_void,
    checkpoint_length: usize,
    history: OpenIec61850ArenaJournalSeedHistory,
) -> i32 {
    let p = match unsafe { read_caller_plan(plan) } {
        Ok(p) => p,
        Err(e) => return e,
    };
    unsafe {
        journal_init(
            plan::Plan::Hosted(p, index),
            config,
            namespace,
            journal,
            journal_length,
            checkpoint,
            checkpoint_length,
            Some(history),
        )
    }
}
#[allow(
    clippy::too_many_arguments,
    reason = "Two independently owned original regions and namespace"
)]
unsafe fn journal_init(
    p: plan::Plan<'_>,
    config: OpenIec61850ArenaJournalStoreConfig,
    namespace: u64,
    journal: *mut c_void,
    journal_length: usize,
    checkpoint: *mut c_void,
    checkpoint_length: usize,
    history: Option<OpenIec61850ArenaJournalSeedHistory>,
) -> i32 {
    boundary(|| {
        if namespace == 0 {
            return Err(ARG);
        }
        let regions = [
            region(journal.cast::<u8>(), journal_length).ok_or(ARG)?,
            region(checkpoint.cast::<u8>(), checkpoint_length).ok_or(ARG)?,
        ];
        if !separate(&regions) {
            return Err(ARG);
        }
        unsafe { p.validate(&regions)? };
        let (text, lengths) = texts(p, config)?;
        let mut layout = OpenIec61850ArenaJournalStoreLayout::default();
        let status = unsafe { openiec61850_arena_journal_store_layout(config, &raw mut layout) };
        if status != 0 {
            return Err(status);
        }
        if journal_length < layout.bytes
            || !journal.addr().is_multiple_of(layout.alignment)
            || checkpoint_length < mem::size_of::<Source>()
            || !checkpoint.addr().is_multiple_of(mem::align_of::<Source>())
        {
            return Err(ARG);
        }
        if unsafe { journal.cast::<u64>().read() } != 0
            || unsafe { checkpoint.cast::<u64>().read() } != 0
        {
            return Err(STATE);
        }
        let name = OpenIec61850ArenaListName {
            scope: 2,
            domain: text[0].as_ptr(),
            domain_length: lengths[0],
            item: text[1].as_ptr(),
            item_length: lengths[1],
        };
        let status = if let Some(history) = history {
            if history.count > config.maximum_records
                || history.next_position.checked_sub(history.retained_from)
                    != u64::try_from(history.count).ok()
            {
                return Err(ARG);
            }
            let record_region = region(history.records, history.count).ok_or(ARG)?;
            if !separate(&[regions[0], regions[1], record_region]) {
                return Err(ARG);
            }
            if history.count != 0 {
                for record in unsafe { core::slice::from_raw_parts(history.records, history.count) }
                {
                    let data = region(record.encoded.data, record.encoded.length).ok_or(ARG)?;
                    if !separate(&[regions[0], regions[1], data]) {
                        return Err(ARG);
                    }
                }
            }
            unsafe {
                openiec61850_arena_journal_store_restore(
                    journal,
                    journal_length,
                    config,
                    name,
                    history.records,
                    history.count,
                    history.retained_from,
                    history.next_position,
                )
            }
        } else {
            unsafe {
                openiec61850_arena_journal_store_init(journal, journal_length, config, name, 0)
            }
        };
        if status != 0 {
            return Err(status);
        }
        // Successful original initialization established the complete base state; publication is infallible.
        unsafe {
            (*journal.cast::<JournalState>()).source_namespace = namespace;
            checkpoint.cast::<Source>().write(Source {
                magic: MAGIC,
                length: checkpoint_length,
                journal: journal.addr(),
                journal_length,
                namespace,
                index: p.index(),
                origin: p.origin(),
                plan_origin: p.plan_origin(),
                text,
                lengths,
            });
        }
        Ok(())
    })
}
#[cfg(feature = "hosted")]
pub(in crate::arena_server::model) unsafe fn validate_original(
    plan: &OpenIec61850SclCallerPlan,
    index: usize,
    checkpoint: *const c_void,
    length: usize,
    journal: *mut c_void,
    journal_length: usize,
) -> Result<(), i32> {
    let s = unsafe { source(checkpoint, length)? };
    if s.index != index
        || !s
            .plan_origin
            .as_ref()
            .is_some_and(|origin| Origin::ptr_eq(origin, plan.startup_origin()))
    {
        return Err(STATE);
    }
    let status = unsafe {
        openiec61850_arena_scl_journal_check(
            checkpoint,
            length,
            journal,
            journal_length,
            ptr::null(),
        )
    };
    if status != 0 {
        return Err(status);
    }
    Ok(())
}
pub(in crate::arena_server::model) unsafe fn validate_seed(
    expected: OpenIec61850ArenaJournalSeed,
    checkpoint: *const c_void,
    length: usize,
    journal: *mut c_void,
    journal_length: usize,
) -> Result<(), i32> {
    let p = plan::Plan::Borrowed(&expected);
    let s = unsafe { source(checkpoint, length)? };
    if s.namespace != expected.namespace {
        return Err(STATE);
    }
    let fields = unsafe { p.fields()? };
    if fields
        .iter()
        .enumerate()
        .any(|(i, v)| *v != &s.text[i][..s.lengths[i]])
    {
        return Err(STATE);
    }
    let status = unsafe {
        openiec61850_arena_scl_journal_check(
            checkpoint,
            length,
            journal,
            journal_length,
            ptr::null(),
        )
    };
    if status == 0 { Ok(()) } else { Err(status) }
}
/// Check original journal address/lifetime namespace/name and optional exact source graph.
/// Records/ordering/permissions are not source metadata; appends preserve construction history.
/// # Safety
/// Original live journal/checkpoint and optional graph, disjoint/serialized. Retire checkpoint
/// before journal reinitialization. NULL graph checks retained original owners after source release.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_scl_journal_check(
    checkpoint: *const c_void,
    checkpoint_length: usize,
    journal: *mut c_void,
    journal_length: usize,
    graph: *const OpenIec61850SclEngineering,
) -> i32 {
    boundary(|| {
        let regions = [
            region(checkpoint.cast::<u8>(), checkpoint_length).ok_or(ARG)?,
            region(journal.cast::<u8>(), journal_length).ok_or(ARG)?,
            region(graph, usize::from(!graph.is_null())).ok_or(ARG)?,
        ];
        if !separate(&regions) {
            return Err(ARG);
        }
        let s = unsafe { source(checkpoint, checkpoint_length)? };
        if s.journal != journal.addr() || s.journal_length != journal_length {
            return Err(STATE);
        }
        let j = unsafe { read_state(journal, journal_length) }.ok_or(STATE)?;
        if j.source_namespace != s.namespace
            || j.owner.is_some()
            || j.store.name()
                != (ObjectName::DomainSpecific {
                    domain_id: &s.text[0][..s.lengths[0]],
                    item_id: &s.text[1][..s.lengths[1]],
                })
        {
            return Err(STATE);
        }
        if !graph.is_null()
            && !unsafe { crate::source_identity::matches(graph, s.origin.as_ref())? }
        {
            return Err(STATE);
        }
        Ok(())
    })
}
/// Copy retained source domain/item/tag after plan release; no terminator or borrowed pointer.
/// SMALL updates required only; other failures preserve outputs. Does not attest record contents.
/// # Safety
/// Original live checkpoint/journal, writable output/required disjoint and outside both owners.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_scl_journal_source_text(
    checkpoint: *const c_void,
    length: usize,
    field: usize,
    out: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let s = unsafe { source(checkpoint, length)? };
        let regions = [
            region(checkpoint.cast::<u8>(), length).ok_or(ARG)?,
            region(
                core::ptr::without_provenance::<u8>(s.journal),
                s.journal_length,
            )
            .ok_or(ARG)?,
            region(out, capacity).ok_or(ARG)?,
            region(required, 1).ok_or(ARG)?,
        ];
        if !separate(&regions) {
            return Err(ARG);
        }
        let n = *s.lengths.get(field).ok_or(ARG)?;
        if capacity < n {
            unsafe {
                required.write(n);
            }
            return Err(SMALL);
        }
        if n != 0 {
            unsafe {
                ptr::copy_nonoverlapping(s.text[field].as_ptr(), out, n);
            }
        }
        unsafe {
            required.write(n);
        }
        Ok(())
    })
}
/// Release the source token; the independent original journal remains live with its records.
/// # Safety
/// Original exclusive live checkpoint exactly once, no concurrent checks/copies.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_scl_journal_source_deinit(
    checkpoint: *mut c_void,
    length: usize,
) -> i32 {
    boundary(|| {
        unsafe {
            source(checkpoint, length)?;
            (*checkpoint.cast::<Source>()).magic = 0;
            ptr::drop_in_place(checkpoint.cast::<Source>());
        }
        Ok(())
    })
}
