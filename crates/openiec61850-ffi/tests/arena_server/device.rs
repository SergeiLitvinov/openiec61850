use super::*;
use crate::server_arena::native_tcp::{Io, receive, transmit};
use core::mem::MaybeUninit;

fn configuration() -> OpenIec61850ArenaDeviceConfig {
    OpenIec61850ArenaDeviceConfig {
        server: config(),
        model: model_api::config(),
        context_bytes: mem::size_of::<Io>(),
        external_bytes: 0,
        maximum_bytes: usize::MAX,
    }
}

pub(super) fn bind(driver: &mut Io) -> (Vec<u128>, OpenIec61850ArenaDeviceBinding) {
    let mut c = configuration();
    let mut required = OpenIec61850ArenaDeviceLayout::default();
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_device_layout(c, &raw mut required) }),
        0
    );
    c.maximum_bytes = required.charged_bytes;
    assert!(required.arena.alignment <= mem::align_of::<u128>());
    let mut memory = vec![0u128; required.arena.bytes.div_ceil(16)];
    let io = OpenIec61850ArenaServerIo {
        context: ptr::from_mut(driver).cast(),
        receive: Some(receive),
        transmit: Some(transmit),
    };
    let mut binding = MaybeUninit::uninit();
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_device_bind(
                memory.as_mut_ptr().cast(),
                required.arena.bytes,
                c,
                io,
                binding.as_mut_ptr(),
            )
        }),
        0
    );
    let b = unsafe { binding.assume_init() };
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_model_init(b.model, b.model_bytes, c.model, ptr::null(), 0)
        }),
        0
    );
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_server_init(
                b.member.arena,
                b.member.length,
                c.server,
                span(&[0xff]),
                span(&[0xff]),
            )
        }),
        0
    );
    (memory, b)
}

#[test]
fn device_binding_checks_total_budget_extents_and_aliases_before_publishing() {
    let mut c = configuration();
    c.context_bytes = 1;
    c.external_bytes = 257;
    let mut l = OpenIec61850ArenaDeviceLayout::default();
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_device_layout(c, &raw mut l) }),
        0
    );
    assert_eq!(l.charged_bytes, l.arena.bytes + 258);
    assert!(l.model_offset >= l.server_bytes);
    assert_eq!(l.model_offset + l.model_bytes, l.arena.bytes);
    let mut memory = vec![0u128; (l.arena.bytes + 1).div_ceil(16)];
    let base = memory.as_mut_ptr().cast::<c_void>();
    let mut context = 0u8;
    let io = OpenIec61850ArenaServerIo {
        context: ptr::from_mut(&mut context).cast(),
        receive: Some(receive),
        transmit: Some(transmit),
    };
    c.maximum_bytes = l.charged_bytes;
    let mut out = MaybeUninit::uninit();
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_device_bind(base, l.arena.bytes, c, io, out.as_mut_ptr())
        }),
        0
    );
    let mut b = unsafe { out.assume_init() };
    assert_eq!(b.member.buffered_octets, c.maximum_bytes);
    assert_eq!(b.model, unsafe { base.byte_add(l.model_offset) });
    b.model_bytes = 91;
    for (length, config, callbacks, status) in [
        (
            l.arena.bytes - 1,
            c,
            io,
            OPENIEC61850_STATUS_BUFFER_TOO_SMALL,
        ),
        (l.arena.bytes + 1, c, io, OPENIEC61850_STATUS_RESOURCE_LIMIT),
        (
            l.arena.bytes,
            OpenIec61850ArenaDeviceConfig {
                maximum_bytes: c.maximum_bytes - 1,
                ..c
            },
            io,
            OPENIEC61850_STATUS_RESOURCE_LIMIT,
        ),
        (
            l.arena.bytes,
            OpenIec61850ArenaDeviceConfig {
                external_bytes: usize::MAX,
                ..c
            },
            io,
            OPENIEC61850_STATUS_RESOURCE_LIMIT,
        ),
        (
            l.arena.bytes,
            c,
            OpenIec61850ArenaServerIo {
                context: b.model,
                ..io
            },
            OPENIEC61850_STATUS_INVALID_ARGUMENT,
        ),
        (
            l.arena.bytes,
            c,
            OpenIec61850ArenaServerIo {
                transmit: None,
                ..io
            },
            OPENIEC61850_STATUS_INVALID_ARGUMENT,
        ),
    ] {
        assert_eq!(
            no_allocator(|| unsafe {
                openiec61850_arena_device_bind(base, length, config, callbacks, &raw mut b)
            }),
            status
        );
        assert_eq!(b.model_bytes, 91);
    }
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_device_bind(base, l.arena.bytes, c, io, base.cast())
        }),
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert!(memory.iter().all(|&word| word == 0));
}
