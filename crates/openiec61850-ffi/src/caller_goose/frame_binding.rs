//! Immutable frame engineering stored in an optional tail of the retained arena.
use super::{ARGUMENT, OK, STATE, frame, ranges_overlap, retained, valid_byte_range, view};
use crate::{
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL as SMALL,
    OPENIEC61850_STATUS_MALFORMED_INPUT as MALFORMED, OpenIec61850Bytes,
    OpenIec61850GooseArenaLayout, OpenIec61850GoosePublishFrame,
};
use core::{ffi::c_void, mem, ptr};

const REFERENCE_BYTES: usize = 256;

#[derive(Clone, Copy, Eq, PartialEq)]
struct Link {
    destination: [u8; 6],
    source: [u8; 6],
    app_id: u16,
    vlan: Option<(u16, u8, u8)>,
    has_goose_id: u8,
}
impl From<&OpenIec61850GoosePublishFrame> for Link {
    fn from(frame: &OpenIec61850GoosePublishFrame) -> Self {
        Self {
            destination: frame.destination,
            source: frame.source,
            app_id: frame.app_id,
            vlan: (frame.has_vlan == 1).then_some((
                frame.vlan_id,
                frame.vlan_priority,
                frame.vlan_drop_eligible,
            )),
            has_goose_id: frame.has_goose_id,
        }
    }
}

struct FrameIdentity {
    link: Link,
    lengths: [usize; 3],
    references: [[u8; REFERENCE_BYTES]; 3],
}

#[repr(C)]
struct BoundArena {
    retained: retained::RetainedArena,
    identity: FrameIdentity,
}

fn spans(frame: &OpenIec61850GoosePublishFrame) -> [OpenIec61850Bytes; 3] {
    [
        frame.control_block_reference,
        frame.data_set,
        frame.goose_id,
    ]
}

// The caller validated the spans and the publisher has an initialized identity tail.
pub(super) unsafe fn matches(arena: *mut c_void, frame: &OpenIec61850GoosePublishFrame) -> bool {
    let identity = unsafe { &*ptr::addr_of!((*arena.cast::<BoundArena>()).identity) };
    identity.link == Link::from(frame)
        && spans(frame).iter().enumerate().all(|(index, &span)| {
            span.length == identity.lengths[index]
                && unsafe { frame::bytes(span) } == &identity.references[index][..span.length]
        })
}

// The original exclusive arena has an initialized identity tail.
pub(super) unsafe fn descriptor(arena: *mut c_void) -> OpenIec61850GoosePublishFrame {
    let identity = unsafe { &*ptr::addr_of!((*arena.cast::<BoundArena>()).identity) };
    let link = identity.link;
    let (vlan_id, vlan_priority, vlan_drop_eligible) = link.vlan.unwrap_or_default();
    let [control_block_reference, data_set, goose_id] =
        core::array::from_fn(|index| OpenIec61850Bytes {
            data: identity.references[index].as_ptr(),
            length: identity.lengths[index],
        });
    OpenIec61850GoosePublishFrame {
        destination: link.destination,
        source: link.source,
        app_id: link.app_id,
        has_vlan: u8::from(link.vlan.is_some()),
        vlan_id,
        vlan_priority,
        vlan_drop_eligible,
        control_block_reference,
        data_set,
        goose_id,
        has_goose_id: link.has_goose_id,
        timestamp: [0; 8],
        data_entry_count: 0,
        all_data: OpenIec61850Bytes {
            data: ptr::null(),
            length: 0,
        },
    }
}

/// Query retained publisher storage with room to pin the frame identity. Initialize the returned
/// complete extent with retained_init, then bind_frame before preparing the first ticket.
/// # Safety
/// Live aligned writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_goose_arena_bound_frame_layout(
    out: *mut OpenIec61850GooseArenaLayout,
) -> i32 {
    if !out.is_aligned()
        || !valid_byte_range(out.cast(), mem::size_of::<OpenIec61850GooseArenaLayout>())
    {
        return ARGUMENT;
    }
    unsafe {
        out.write(OpenIec61850GooseArenaLayout {
            bytes: mem::size_of::<BoundArena>(),
            alignment: mem::align_of::<BoundArena>(),
        });
    };
    OK
}

/// Copy the Ethernet and control/DataSet identity into a fresh retained publisher. Subsequent
/// frame descriptors must match every bound field. The same binding can be repeated. Reinitialize
/// to change identity. Pass an empty payload and zero count. UTC comes from the sample.
/// # Safety
/// Live exclusive retained arena, initialized over the complete bound-frame extent. All input
/// spans must remain readable throughout the call and disjoint from that arena.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_goose_arena_bind_frame(
    arena: *mut c_void,
    length: usize,
    frame: OpenIec61850GoosePublishFrame,
) -> i32 {
    let inputs = spans(&frame);
    if frame.all_data.length != 0
        || frame.data_entry_count != 0
        || inputs.iter().any(|span| {
            !valid_byte_range(span.data, span.length)
                || ranges_overlap(span.data, span.length, arena.cast(), length)
        })
    {
        return ARGUMENT;
    }
    if let Err(status) = frame::validate_link(&frame) {
        return status;
    }
    if inputs.iter().any(|span| span.length > REFERENCE_BYTES) {
        return super::RESOURCE;
    }
    let state = match unsafe { view(arena, length) } {
        Ok(state) if state.magic == retained::MAGIC => state,
        Ok(_) => return STATE,
        Err(status) => return status,
    };
    if length < mem::size_of::<BoundArena>() {
        return SMALL;
    }
    if !arena.addr().is_multiple_of(mem::align_of::<BoundArena>()) {
        return ARGUMENT;
    }
    let retained = unsafe { retained::payloads(arena) };
    if retained.frame_bound {
        return if unsafe { matches(arena, &frame) } {
            OK
        } else {
            STATE
        };
    }
    if state.next_ticket != 1 {
        return STATE;
    }
    let mut identity = FrameIdentity {
        link: Link::from(&frame),
        lengths: [0; 3],
        references: [[0; REFERENCE_BYTES]; 3],
    };
    for (index, span) in inputs.into_iter().enumerate() {
        let value = unsafe { frame::bytes(span) };
        if (index < 2 || frame.has_goose_id == 1) && (value.is_empty() || !value.is_ascii()) {
            return MALFORMED;
        }
        identity.lengths[index] = value.len();
        identity.references[index][..value.len()].copy_from_slice(value);
    }
    let tail = unsafe { ptr::addr_of_mut!((*arena.cast::<BoundArena>()).identity) };
    unsafe { tail.write(identity) };
    retained.frame_bound = true;
    OK
}
