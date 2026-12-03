//! Two row banks remain inside the one original private model region.
use super::{
    CallerMmsModel, CallerMmsWriteBuffer, CallerNamedListSlot, ModelState,
    OpenIec61850ArenaModelConfig, OpenIec61850ArenaModelLayout, OpenIec61850ArenaModelVariable,
    Regions, Row, WriteResult, build_rows, c_void, mem, model_layout, model_state, output,
    ranges_overlap, slice, valid_byte_range,
};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OPENIEC61850_STATUS_MALFORMED_INPUT as MALFORMED,
};
mod commit;
pub use commit::*;
#[cfg(feature = "hosted")]
pub(in crate::arena_server::model) use commit::{PublicationGuard, commit_guarded};
pub(super) struct Publication {
    root_rows: usize,
    root_bytes: usize,
    tail_rows: usize,
    tail_bytes: usize,
    active_tail: bool,
    ready: bool,
    candidate: Option<CallerMmsModel<'static, 'static, 'static, 'static>>,
}
/// Private disjoint row/registry loans used only by the synchronous native coordinator.
pub(in crate::arena_server::model) struct PublicationParts<'a> {
    pub live: &'a mut CallerMmsModel<'static, 'static, 'static, 'static>,
    pub candidate: &'a mut CallerMmsModel<'static, 'static, 'static, 'static>,
    pub lists: &'a mut super::CallerNamedListRegistry<'static, 'static>,
}
impl ModelState {
    pub(in crate::arena_server::model) fn proposed_model(
        &self,
        expected: OpenIec61850ArenaModelPublication,
    ) -> Result<&CallerMmsModel<'static, 'static, 'static, 'static>, i32> {
        let version = self.model.version().ok_or(STATE)?;
        if version.namespace != expected.expected_namespace
            || version.generation != expected.expected_generation
        {
            return Err(STATE);
        }
        let publication = self.publication.as_ref().filter(|p| p.ready).ok_or(STATE)?;
        publication.candidate.as_ref().ok_or(STATE)
    }
    pub(in crate::arena_server::model) fn publication_parts(
        &mut self,
        expected: OpenIec61850ArenaModelPublication,
    ) -> Result<PublicationParts<'_>, i32> {
        self.proposed_model(expected)?;
        Ok(PublicationParts {
            live: &mut self.model,
            candidate: self
                .publication
                .as_mut()
                .and_then(|p| p.candidate.as_mut())
                .ok_or(STATE)?,
            lists: &mut self.lists,
        })
    }
    pub(in crate::arena_server::model) fn finish_publication(&mut self) {
        let publication = self.publication.as_mut().expect("admitted staged model");
        publication.active_tail = !publication.active_tail;
        publication.ready = false;
        self.directory.fill(0);
    }
}
/// Local publication lineage and staged-row diagnostics; not wire ConfRev or remote proof.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaModelVersion {
    /// Caller-selected nonzero namespace, unique for this model lifetime.
    pub namespace: u64,
    /// Nonwrapping live publication generation, initially one.
    pub generation: u64,
    /// Zero/one independently copied candidate is ready.
    pub staged: u32,
    /// Candidate row count, otherwise zero. Zero rows can be a valid staged model.
    pub staged_variables: usize,
}
fn row_width(c: OpenIec61850ArenaModelConfig) -> Option<usize> {
    c.maximum_identifier_bytes
        .checked_mul(2)?
        .checked_add(c.maximum_schema_bytes)?
        .checked_add(c.maximum_value_bytes)
}
/// Enable local structural lineage on the original model without installing a second row bank.
/// Call before binding version-qualified consumers. Idempotent for the same nonzero namespace;
/// no rows, definitions or wire ConfRev are changed. Existing unversioned bindings become stale.
/// Use a new namespace for fresh/reinitialized storage. Publication still needs its own layout.
/// # Safety
/// Original exclusive stable model, writable aligned output outside its full extent; serialized
/// calls and original source/consumer quiescence. Failure preserves model/version and output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_model_enable_versioning(
    arena: *mut c_void,
    length: usize,
    namespace: u64,
    out: *mut OpenIec61850ArenaModelVersion,
) -> i32 {
    if namespace == 0 || !output(arena, length, out) {
        return ARGUMENT;
    }
    let Some(s) = (unsafe { model_state(arena, length) }) else {
        return STATE;
    };
    let Ok(version) = s.model.enable_versioning(namespace) else {
        return STATE;
    };
    let value = info(s).unwrap_or(OpenIec61850ArenaModelVersion {
        namespace: version.namespace,
        generation: version.generation,
        staged: 0,
        staged_variables: 0,
    });
    unsafe {
        out.write(value);
    }
    0
}
fn layout(c: OpenIec61850ArenaModelConfig) -> Option<(OpenIec61850ArenaModelLayout, Publication)> {
    let base = model_layout(c)?;
    let mut root = Regions {
        offset: mem::size_of::<ModelState>(),
    };
    let root_rows = root.reserve::<Row>(c.maximum_variables)?;
    root.reserve::<CallerNamedListSlot<'static>>(c.maximum_lists)?;
    root.reserve::<CallerMmsWriteBuffer<'static>>(c.maximum_batch)?;
    root.reserve::<WriteResult>(c.maximum_batch)?;
    root.reserve::<usize>(c.maximum_variables.max(c.maximum_lists))?;
    let width = row_width(c)?.checked_mul(c.maximum_variables)?;
    let root_bytes = root.reserve::<u8>(width)?;
    let mut tail = Regions { offset: base.bytes };
    let tail_rows = tail.reserve::<Row>(c.maximum_variables)?;
    let tail_bytes = tail.reserve::<u8>(width)?;
    isize::try_from(tail.offset).ok()?;
    Some((
        OpenIec61850ArenaModelLayout {
            bytes: tail.offset,
            alignment: base.alignment,
        },
        Publication {
            root_rows,
            root_bytes,
            tail_rows,
            tail_bytes,
            active_tail: false,
            ready: false,
            candidate: None,
        },
    ))
}
fn info(s: &ModelState) -> Option<OpenIec61850ArenaModelVersion> {
    let version = s.model.version()?;
    let publication = s.publication.as_ref()?;
    let candidate = publication.candidate.as_ref().filter(|_| publication.ready);
    Some(OpenIec61850ArenaModelVersion {
        namespace: version.namespace,
        generation: version.generation,
        staged: u32::from(candidate.is_some()),
        staged_variables: candidate.map_or(0, CallerMmsModel::len),
    })
}
/// Query storage for the original model plus a second row/name/schema/value bank.
/// Initialize with model_init using this complete extent, then publication_init.
/// No second model arena, heap allocation or external lifetime dependency is introduced.
/// # Safety
/// Aligned writable output; no arena access or I/O occurs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_model_publication_layout(
    c: OpenIec61850ArenaModelConfig,
    out: *mut OpenIec61850ArenaModelLayout,
) -> i32 {
    if !output(core::ptr::null(), 0, out) {
        return ARGUMENT;
    }
    let Some((value, _)) = layout(c) else {
        return ARGUMENT;
    };
    unsafe {
        out.write(value);
    }
    0
}
/// Enable two-bank publication and local lineage before constructing dependent services.
/// Live model/data/list contents survive. Failure preserves both state and output.
/// # Safety
/// Exclusive live region initialized at publication_layout extent; aligned external output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_model_publication_init(
    arena: *mut c_void,
    length: usize,
    namespace: u64,
    out: *mut OpenIec61850ArenaModelVersion,
) -> i32 {
    if !output(arena, length, out) {
        return ARGUMENT;
    }
    let Some(s) = (unsafe { model_state(arena, length) }) else {
        return STATE;
    };
    if s.publication.is_some() {
        return STATE;
    }
    let Some((required, publication)) = layout(s.config) else {
        return ARGUMENT;
    };
    if length < required.bytes || namespace == 0 {
        return ARGUMENT;
    }
    let Ok(version) = s.model.enable_versioning(namespace) else {
        return STATE;
    };
    s.publication = Some(publication);
    unsafe {
        out.write(OpenIec61850ArenaModelVersion {
            namespace: version.namespace,
            generation: version.generation,
            staged: 0,
            staged_variables: 0,
        });
    }
    0
}
/// Inspect lineage and staged status without I/O, allocation or exposing private pointers.
/// # Safety
/// Exclusive live original model and aligned writable output outside the entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_model_publication_inspect(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaModelVersion,
) -> i32 {
    if !output(arena, length, out) {
        return ARGUMENT;
    }
    let Some(s) = (unsafe { model_state(arena, length) }) else {
        return STATE;
    };
    let Some(value) = info(s) else {
        return STATE;
    };
    unsafe {
        out.write(value);
    }
    0
}
/// Copy a complete candidate into the inactive row bank using the original initialization
/// engine/quotas. Inputs are not retained. Live model, named lists and service scratch remain
/// untouched, including after malformed input. Restaging discards any older candidate first;
/// inactive scratch bytes may change on malformed input, but no partial candidate is published.
/// # Safety
/// Exclusive original initialized publication region; aligned immutable row array and all
/// referenced byte spans outside the complete region and writable aligned progress output.
/// Input spans must also be disjoint from output. No callback, I/O or allocator is used.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "preflight all source/output aliasing before releasing and rebuilding the one inactive row bank"
)]
pub unsafe extern "C" fn openiec61850_arena_model_publication_stage(
    arena: *mut c_void,
    length: usize,
    rows: *const OpenIec61850ArenaModelVariable,
    count: usize,
    out: *mut OpenIec61850ArenaModelVersion,
) -> i32 {
    if !output(arena, length, out) {
        return ARGUMENT;
    }
    let Some(s) = (unsafe { model_state(arena, length) }) else {
        return STATE;
    };
    let Some(version) = s.model.version() else {
        return STATE;
    };
    let Some(bank_length) =
        row_width(s.config).and_then(|width| width.checked_mul(s.config.maximum_variables))
    else {
        return ARGUMENT;
    };
    let Some(publication) = &mut s.publication else {
        return STATE;
    };
    let Some(extent) = count.checked_mul(mem::size_of::<OpenIec61850ArenaModelVariable>()) else {
        return ARGUMENT;
    };
    if count > s.config.maximum_variables
        || (count != 0 && (!rows.is_aligned() || !valid_byte_range(rows.cast(), extent)))
        || ranges_overlap(arena.cast(), length, rows.cast(), extent)
        || ranges_overlap(
            out.cast(),
            mem::size_of::<OpenIec61850ArenaModelVersion>(),
            rows.cast(),
            extent,
        )
    {
        return ARGUMENT;
    }
    let rows = if count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(rows, count) }
    };
    for source in rows {
        for span in [source.domain, source.item, source.schema, source.value] {
            if !valid_byte_range(span.data, span.length)
                || ranges_overlap(arena.cast(), length, span.data, span.length)
                || ranges_overlap(
                    out.cast(),
                    mem::size_of::<OpenIec61850ArenaModelVersion>(),
                    span.data,
                    span.length,
                )
            {
                return ARGUMENT;
            }
        }
    }
    publication.candidate = None; // Release the inactive bank's previous Rust borrows before reusing it.
    publication.ready = false;
    let (offset, bytes) = if publication.active_tail {
        (publication.root_rows, publication.root_bytes)
    } else {
        (publication.tail_rows, publication.tail_bytes)
    };
    // SAFETY: layout admitted both banks; the inactive bank is disjoint from live rows, all
    // retained lists/scratch, the header, inputs and output. Every view remains inside this arena.
    let bank =
        unsafe { slice::from_raw_parts_mut(arena.byte_add(bytes).cast::<u8>(), bank_length) };
    let Some(candidate) = (unsafe {
        build_rows(
            arena,
            length,
            s.config,
            rows,
            arena.byte_add(offset).cast(),
            bank,
        )
    }) else {
        return MALFORMED;
    };
    publication.candidate = Some(candidate);
    publication.ready = true;
    unsafe {
        out.write(OpenIec61850ArenaModelVersion {
            namespace: version.namespace,
            generation: version.generation,
            staged: 1,
            staged_variables: count,
        });
    }
    0
}
/// Release only staged/retired row views; active rows and all bytes remain unchanged.
/// # Safety
/// Exclusive original publication region; dependent external services remain caller-owned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_model_publication_discard(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    let Some(s) = (unsafe { model_state(arena, length) }) else {
        return STATE;
    };
    let Some(publication) = &mut s.publication else {
        return STATE;
    };
    publication.candidate = None;
    publication.ready = false;
    0
}
