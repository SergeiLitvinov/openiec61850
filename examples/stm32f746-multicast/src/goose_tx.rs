//! Retained GOOSE ticket adapter for the board's nonblocking Ethernet DMA.
use crate::{port, protocol};
use core::{ffi::c_void, mem, slice};
use openiec61850_ffi::*;
use openiec61850_platform::EthernetPort;

/// Application-owned memory for one retained publisher and its encoder.
pub struct GooseTx {
    arena: [u64; 640],
    length: usize,
    workspace: [u8; OPENIEC61850_GOOSE_FRAME_WORKSPACE_OCTETS],
    ticket: Option<u64>,
    #[cfg(feature = "goose-driver-stress")]
    retry: RetryCheck,
}

impl GooseTx {
    pub fn new() -> Self {
        // The opaque arena cannot be moved after initialization. Initialize lazily in poll.
        Self {
            arena: [0; 640],
            length: 0,
            workspace: [0; OPENIEC61850_GOOSE_FRAME_WORKSPACE_OCTETS],
            ticket: None,
            #[cfg(feature = "goose-driver-stress")]
            retry: RetryCheck {
                bytes: [0; 1522],
                length: 0,
                injected: false,
            },
        }
    }

    pub fn idle(&self) -> bool {
        self.ticket.is_none()
    }

    fn initialize(&mut self, now: u64) {
        let mut layout = OpenIec61850GooseArenaLayout::default();
        assert_eq!(
            unsafe { openiec61850_goose_arena_bound_frame_layout(&raw mut layout) },
            0
        );
        assert!(
            layout.bytes <= mem::size_of::<[u64; 640]>()
                && layout.alignment <= mem::align_of::<u64>()
        );
        let config = OpenIec61850GooseArenaConfig {
            abi_version: OPENIEC61850_ABI_VERSION_1,
            mode: 0,
            configuration_revision: 1,
            minimum_interval_ms: 20,
            maximum_interval_ms: 1000,
            time_allowed_to_live_multiplier: 2,
            simulation: 0,
            needs_commissioning: 0,
            interval_count: 0,
            intervals_ms: [0; 32],
        };
        let mut plan = OpenIec61850GooseFramePlan {
            destination: protocol::GOOSE.octets(),
            source: protocol::BOARD.octets(),
            app_id: protocol::GOOSE_ID,
            configuration_revision: 1,
            has_vlan: 0,
            vlan_priority: 0,
            vlan_drop_eligible: 0,
            vlan_id: 0,
            has_goose_id: 1,
            reference_lengths: [0; 3],
            control_block_reference: [0; 256],
            data_set: [0; 256],
            goose_id: [0; 256],
        };
        for ((buffer, value), length) in [
            (&mut plan.control_block_reference, protocol::CONTROL),
            (&mut plan.data_set, protocol::DATASET),
            (&mut plan.goose_id, "F746_LAB"),
        ]
        .into_iter()
        .zip(&mut plan.reference_lengths)
        {
            buffer[..value.len()].copy_from_slice(value.as_bytes());
            *length = u16::try_from(value.len()).unwrap();
        }
        let arena = self.arena.as_mut_ptr().cast();
        assert_eq!(
            unsafe { openiec61850_goose_arena_retained_init(arena, layout.bytes, config, now) },
            0
        );
        assert_eq!(
            unsafe {
                openiec61850_goose_arena_bind_frame_plan(arena, layout.bytes, &raw const plan)
            },
            0
        );
        self.length = layout.bytes;
        rtt_target::rprintln!(
            "GOOSE_DRIVER arena={} scratch={}",
            self.length,
            self.workspace.len()
        );
    }

    /// None is not due. Some(false) is DMA backpressure and retains the original ticket.
    pub fn poll(&mut self, port: &mut port::Port, now: u64, state: bool) -> Option<bool> {
        if self.length == 0 {
            self.initialize(now);
        }
        let arena = self.arena.as_mut_ptr().cast();
        let ticket = if let Some(ticket) = self.ticket {
            ticket
        } else {
            let value = [0x83, 1, u8::from(state) * 0xff];
            let sample = OpenIec61850GoosePayload {
                data: OpenIec61850Bytes {
                    data: value.as_ptr(),
                    length: value.len(),
                },
                count: 1,
                timestamp: [0, 0, 0, 0, 0, 0, 0, 0x7f],
            };
            let mut result = OpenIec61850GooseArenaResult::default();
            assert_eq!(
                unsafe {
                    openiec61850_goose_arena_prepare_retained(
                        arena,
                        self.length,
                        now,
                        0,
                        sample,
                        &raw mut result,
                    )
                },
                0
            );
            if result.due == 0 {
                assert_eq!(
                    unsafe {
                        openiec61850_goose_arena_commit(arena, self.length, result.ticket, 1)
                    },
                    0
                );
                return None;
            }
            self.ticket = Some(result.ticket);
            result.ticket
        };
        let mut sent = 0;
        let mut target = SendTarget {
            port,
            #[cfg(feature = "goose-driver-stress")]
            retry: &mut self.retry,
            #[cfg(feature = "goose-driver-stress")]
            pressure: state,
            #[cfg(feature = "goose-driver-stress")]
            verified: false,
        };
        assert_eq!(
            unsafe {
                openiec61850_goose_arena_flush_bound_frame(
                    arena,
                    self.length,
                    ticket,
                    self.workspace.as_mut_ptr(),
                    self.workspace.len(),
                    Some(send),
                    (&raw mut target).cast(),
                    &raw mut sent,
                )
            },
            0
        );
        #[cfg(feature = "goose-driver-stress")]
        if target.verified {
            rtt_target::rprintln!("GOOSE_DMA_RETRY verified ticket={}", ticket);
        }
        if sent == 1 {
            self.ticket = None;
        }
        Some(sent == 1)
    }
}

#[cfg(feature = "goose-driver-stress")]
struct RetryCheck {
    bytes: [u8; 1522],
    length: usize,
    injected: bool,
}
struct SendTarget<'a> {
    port: &'a mut port::Port,
    #[cfg(feature = "goose-driver-stress")]
    retry: &'a mut RetryCheck,
    #[cfg(feature = "goose-driver-stress")]
    pressure: bool,
    #[cfg(feature = "goose-driver-stress")]
    verified: bool,
}

unsafe extern "C" fn send(context: *mut c_void, bytes: *const u8, length: usize) -> isize {
    let target = unsafe { &mut *context.cast::<SendTarget<'_>>() };
    let frame = unsafe { slice::from_raw_parts(bytes, length) };
    #[cfg(feature = "goose-driver-stress")]
    let result = {
        let retry = &mut target.retry;
        if retry.length != 0 && frame != &retry.bytes[..retry.length] {
            return -2;
        }
        if target.pressure && !retry.injected {
            retry.injected = true;
            let result = target.port.transmit_under_pressure(frame);
            if matches!(result, Err(port::Error::WouldBlock)) {
                retry.bytes[..length].copy_from_slice(frame);
                retry.length = length;
            }
            result
        } else {
            let result = target.port.transmit(frame);
            if result.is_ok() && retry.length != 0 {
                target.verified = true;
                retry.length = 0;
            }
            result
        }
    };
    #[cfg(not(feature = "goose-driver-stress"))]
    let result = target.port.transmit(frame);
    match result {
        Ok(()) => isize::try_from(length).unwrap_or(-2),
        Err(port::Error::WouldBlock) => -1,
        Err(_) => -2,
    }
}

// The freestanding C profile owns the panic handler. This board supplies its terminal hook.
#[unsafe(no_mangle)]
extern "C" fn openiec61850_panic_abort() -> ! {
    rtt_target::rprintln!("GOOSE_DRIVER panic");
    loop {
        cortex_m::asm::wfi();
    }
}
