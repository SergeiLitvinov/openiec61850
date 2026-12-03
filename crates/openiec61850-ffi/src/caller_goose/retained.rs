//! Optional double buffer for GOOSE DataSet values and state-change UTC.
use super::{
    ARGUMENT, Arena, OK, OpenIec61850Bytes, OpenIec61850GooseArenaConfig,
    OpenIec61850GooseArenaLayout, OpenIec61850GooseArenaResult, RESOURCE, STATE, frame, init,
    ranges_overlap, result_valid, valid_byte_range, view,
};
use core::{ffi::c_void, mem, ptr};

pub(super) const MAGIC: u64 = 0x6185_0a00_6005_0002;
const DATA_BYTES: usize = 1400;

/// One live DataSet sample with its candidate state-change timestamp.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850GoosePayload {
    /// Consecutive MMS Data values. A due preparation copies the complete span.
    pub data: OpenIec61850Bytes,
    /// Number of top-level values.
    pub count: u32,
    /// Raw UTC used for the first publication or a changed DataSet.
    pub timestamp: [u8; 8],
}

pub(super) struct Payload {
    bytes: [u8; DATA_BYTES],
    length: usize,
    pub(super) count: u32,
    pub(super) timestamp: [u8; 8],
}
impl Payload {
    const EMPTY: Self = Self {
        bytes: [0; DATA_BYTES],
        length: 0,
        count: 0,
        timestamp: [0; 8],
    };

    pub(super) fn data(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}

#[cfg(feature = "caller-server")]
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct ModelSource {
    pub model_address: usize,
    pub model_length: usize,
    pub identity: openiec61850_mms::server::CallerNamedListIdentity,
    pub association: u64,
}

pub(super) struct Payloads {
    pub(super) frame_bound: bool,
    pub(super) revision: u32,
    #[cfg(feature = "caller-server")]
    source: Option<ModelSource>,
    accepted: Option<usize>,
    slots: [Payload; 2],
}
impl Payloads {
    fn pending_index(&self) -> usize {
        self.accepted.map_or(0, |index| 1 - index)
    }

    pub(super) fn pending(&self) -> &Payload {
        &self.slots[self.pending_index()]
    }

    pub(super) fn accept(&mut self) {
        self.accepted = Some(self.pending_index());
    }
}

#[repr(C)]
pub(super) struct RetainedArena {
    base: Arena,
    payloads: Payloads,
}

pub(super) fn layout(retain: bool) -> OpenIec61850GooseArenaLayout {
    if retain {
        OpenIec61850GooseArenaLayout {
            bytes: mem::size_of::<RetainedArena>(),
            alignment: mem::align_of::<RetainedArena>(),
        }
    } else {
        OpenIec61850GooseArenaLayout {
            bytes: mem::size_of::<Arena>(),
            alignment: mem::align_of::<Arena>(),
        }
    }
}

pub(super) unsafe fn initialize(arena: *mut c_void, revision: u32) {
    let tail = unsafe { ptr::addr_of_mut!((*arena.cast::<RetainedArena>()).payloads) };
    unsafe {
        tail.write(Payloads {
            frame_bound: false,
            revision,
            #[cfg(feature = "caller-server")]
            source: None,
            accepted: None,
            slots: [Payload::EMPTY; 2],
        });
    };
}

// Only after validating the initialized retained layout. This region excludes the base Arena.
pub(super) unsafe fn payloads<'a>(arena: *mut c_void) -> &'a mut Payloads {
    unsafe { &mut *ptr::addr_of_mut!((*arena.cast::<RetainedArena>()).payloads) }
}

#[cfg(feature = "caller-server")]
pub(crate) unsafe fn check_source(
    arena: *mut c_void,
    length: usize,
    source: Option<ModelSource>,
) -> Result<(), i32> {
    if unsafe { view(arena, length) }?.magic != MAGIC {
        return Err(STATE);
    }
    let bound = unsafe { payloads(arena) }.source;
    if bound.is_some() && bound != source {
        return Err(STATE);
    }
    Ok(())
}

#[cfg(feature = "caller-server")]
unsafe fn preflight_source_binding(
    arena: *mut c_void,
    length: usize,
    source: ModelSource,
) -> Result<(), i32> {
    let state = unsafe { view(arena, length) }?;
    if state.magic != MAGIC {
        return Err(STATE);
    }
    let bound = unsafe { payloads(arena) }.source;
    if bound != Some(source) && (bound.is_some() || state.next_ticket != 1) {
        return Err(STATE);
    }
    Ok(())
}

#[cfg(feature = "caller-server")]
pub(crate) unsafe fn bind_source(
    arena: *mut c_void,
    length: usize,
    source: ModelSource,
) -> Result<(), i32> {
    unsafe {
        preflight_source_binding(arena, length, source)?;
        payloads(arena).source = Some(source);
    }
    Ok(())
}

// The original source is resolved before this call. No fallible operation follows frame binding.
#[cfg(feature = "caller-server")]
pub(crate) unsafe fn bind_plan_and_source(
    arena: *mut c_void,
    length: usize,
    plan: *const crate::OpenIec61850GooseFramePlan,
    source: ModelSource,
) -> Result<(), i32> {
    unsafe {
        preflight_source_binding(arena, length, source)?;
    }
    let status = unsafe { super::openiec61850_goose_arena_bind_frame_plan(arena, length, plan) };
    if status != OK {
        return Err(status);
    }
    unsafe { payloads(arena) }.source = Some(source);
    Ok(())
}

/// Query caller storage for a publisher that retains accepted and pending payloads.
/// # Safety
/// Live aligned writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_goose_arena_retained_layout(
    out: *mut OpenIec61850GooseArenaLayout,
) -> i32 {
    if !out.is_aligned()
        || !valid_byte_range(out.cast(), mem::size_of::<OpenIec61850GooseArenaLayout>())
    {
        return ARGUMENT;
    }
    unsafe { out.write(layout(true)) };
    OK
}

/// Initialize the opt-in retained layout. Use prepare_retained, encode_frame and the
/// existing commit/deinit operations. Failure preserves storage.
/// # Safety
/// Live writable stable aligned region from retained_layout. Storage must be uninitialized
/// or deinitialized. Keep its address and extent stable and serialize every operation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_goose_arena_retained_init(
    arena: *mut c_void,
    length: usize,
    config: OpenIec61850GooseArenaConfig,
    now_ms: u64,
) -> i32 {
    unsafe { init(arena, length, &config, now_ms, true) }
}

/// Compare a live sample with the accepted payload and prepare a transactional candidate.
/// Repeated preparation returns the pending ticket and preserves its copied sample.
/// Due candidates retain the supplied timestamp on first/change and the accepted UTC on
/// retransmission. Frame encoding validates the MMS Data. Commit sent=1 promotes both the
/// scheduler and the due sample; discard leaves the accepted sample untouched.
/// # Safety
/// Exclusive retained arena. The aligned result and complete readable sample are external
/// to the arena and disjoint from each other. Keep the sample stable during this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_goose_arena_prepare_retained(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    manual_ttl_ms: u32,
    sample: OpenIec61850GoosePayload,
    out: *mut OpenIec61850GooseArenaResult,
) -> i32 {
    let span = sample.data;
    if !result_valid(arena, length, out)
        || !valid_byte_range(span.data, span.length)
        || ranges_overlap(span.data, span.length, arena.cast(), length)
        || ranges_overlap(
            span.data,
            span.length,
            out.cast(),
            mem::size_of::<OpenIec61850GooseArenaResult>(),
        )
    {
        return ARGUMENT;
    }
    if span.length > DATA_BYTES || sample.count > 256 {
        return RESOURCE;
    }
    #[cfg(feature = "caller-server")]
    if let Err(status) = unsafe { check_source(arena, length, None) } {
        return status;
    }
    unsafe {
        prepare_with(
            arena,
            length,
            now_ms,
            manual_ttl_ms,
            sample.timestamp,
            out,
            |output| {
                let data = frame::bytes(span);
                output[..data.len()].copy_from_slice(data);
                Ok((data.len(), sample.count))
            },
        )
    }
}

// Caller preflights the result and every region used by sample before this call.
pub(crate) unsafe fn prepare_with(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    manual_ttl_ms: u32,
    timestamp: [u8; 8],
    out: *mut OpenIec61850GooseArenaResult,
    sample: impl FnOnce(&mut [u8]) -> Result<(usize, u32), i32>,
) -> i32 {
    let state = match unsafe { view(arena, length) } {
        Ok(state) if state.magic == MAGIC => state,
        Ok(_) => return STATE,
        Err(status) => return status,
    };
    if state.pending.is_none() {
        let retained = unsafe { payloads(arena) };
        let index = retained.pending_index();
        let [first, second] = &mut retained.slots;
        let (pending, previous) = if index == 0 {
            (first, second)
        } else {
            (second, first)
        };
        let (length, count) = match sample(&mut pending.bytes) {
            Ok(value) => value,
            Err(status) => return status,
        };
        if length > pending.bytes.len() || count > 256 {
            return RESOURCE;
        }
        let has_previous = retained.accepted.is_some();
        let changed = has_previous
            && (previous.count != count || previous.data() != &pending.bytes[..length]);
        if let Err(status) = state.stage(now_ms, manual_ttl_ms, changed) {
            return status;
        }
        if state.result.due == 1 {
            pending.length = length;
            pending.count = count;
            pending.timestamp = if changed || !has_previous {
                timestamp
            } else {
                previous.timestamp
            };
        }
    }
    unsafe { out.write(state.result) };
    OK
}
