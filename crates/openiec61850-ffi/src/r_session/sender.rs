//! Caller-owned retained datagrams over the original sender and datagram-driver contract.
use super::{
    ARG, DriverError, EMPTY_PAYLOAD, FAILED, Key, MAX_PAYLOADS, OPENIEC61850_ABI_VERSION_1,
    OpenIec61850RSessionPayload, OpenIec61850RSessionSenderConfig, OpenIec61850RSessionSenderEpoch,
    OpenIec61850RSessionSenderInfo, OpenIec61850RSessionTransmit, Region, STATE, SessionLimits,
    SessionSender, SessionVersion, arena, c_void, disjoint_from, error, header, key, mem, payloads,
    policy, ptr, region, replacement, separate, slice, status, unused,
};
use openiec61850_platform::{DatagramPort, DatagramReceive, DatagramTransmit};
mod epoch;
pub use epoch::*;
use epoch::{EpochSource, epoch_failure};
const MAGIC: u64 = 0x6185_0a00_5253_5301;
#[repr(C)]
pub(super) struct State {
    magic: u64,
    length: usize,
    sender: SessionSender<'static>,
    key: Key<'static>,
    packet: Region,
    key_region: Region,
    limits: SessionLimits,
}
unsafe fn state<'a>(pointer: *mut c_void, length: usize) -> Result<&'a mut State, i32> {
    let r = arena::<State>(pointer, length)?;
    if unsafe { ptr::read_unaligned(r.0.cast::<u64>()) } != MAGIC {
        return Err(STATE);
    }
    let state = unsafe { &mut *pointer.cast::<State>() };
    if state.length != length {
        return Err(STATE);
    }
    Ok(state)
}
/// Initialize stable caller storage and borrow an exclusive packet buffer/immutable key.
/// No allocation or I/O. Failure changes no caller region or ownership. Storage must initially
/// contain initialized bytes; an already live sender cannot be reinitialized. Packet/key/arena
/// remain stable and inaccessible to other operations until deinit or successful key replacement.
/// # Safety
/// Aligned initialized writable arena/packet, readable immutable key, mutually disjoint and
/// live for the sender lifetime. Externally synchronize every operation; no re-entry/unwinding.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_r_session_sender_init(
    pointer: *mut c_void,
    length: usize,
    config: OpenIec61850RSessionSenderConfig,
) -> i32 {
    status(unsafe { initialize(pointer, length, config, None, SessionVersion::V2) })
}
/// Initialize the same sender with explicit version 1 or 2; legacy sender_init retains V2.
/// V1 rejects encrypted policy before publication or backend calls. Version is fixed until deinit.
/// # Safety
/// Identical caller arena/packet/key lifetime and serialization rules as sender_init.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_r_session_sender_init_version(
    pointer: *mut c_void,
    length: usize,
    config: OpenIec61850RSessionSenderConfig,
    protocol_version: u32,
) -> i32 {
    status((|| unsafe {
        initialize(
            pointer,
            length,
            config,
            None,
            super::version(protocol_version)?,
        )
    })())
}
unsafe fn initialize(
    pointer: *mut c_void,
    length: usize,
    config: OpenIec61850RSessionSenderConfig,
    mut source: Option<EpochSource>,
    version: SessionVersion,
) -> Result<(), i32> {
    let owned = arena::<State>(pointer, length)?;
    unsafe {
        unused(owned, MAGIC)?;
    }
    if config.abi_version != OPENIEC61850_ABI_VERSION_1
        || !(1..=65507).contains(&config.packet_capacity)
    {
        return Err(ARG);
    }
    let packet = region(config.packet, config.packet_capacity).ok_or(ARG)?;
    let key_region = region(config.security.key.data, config.security.key.length).ok_or(ARG)?;
    if !separate(&[owned, packet, key_region]) {
        return Err(ARG);
    }
    let header = header(config.header)?;
    let (limits, wire) = policy(config.policy)?;
    let (key, key_region) = unsafe { key(config.security)? };
    version
        .validate_security(key.provider().profile())
        .map_err(error)?;
    if header.key_id != key.provider().key_id() {
        return Err(ARG);
    }
    if let Some(source) = source {
        source.validate(&[owned, packet, key_region])?;
    }
    let bytes = unsafe { slice::from_raw_parts_mut(config.packet, config.packet_capacity) };
    let sender = if let Some(source) = source.as_mut() {
        let Some(sender) =
            SessionSender::with_reserved_epoch(header, key.provider(), wire, bytes, source)
                .map_err(epoch_failure)?
        else {
            unsafe {
                source.ready.write(0);
            }
            return Ok(());
        };
        sender
    } else {
        SessionSender::with_version(header, config.nonce_prefix, wire, version, bytes)
    };
    unsafe {
        pointer.cast::<State>().write(State {
            magic: MAGIC,
            length,
            sender,
            key,
            packet,
            key_region,
            limits,
        });
    }
    if let Some(source) = source {
        unsafe {
            source.ready.write(1);
        }
    }
    Ok(())
}
/// Prepare one complete protected packet through the original no-alloc sender. Inputs are
/// borrowed only for this call. All inputs, key, scratch, packet, arena and output metadata
/// must be disjoint. Error preserves output metadata/packet; crypto failure still burns its
/// sequence. Pending output must be flushed/discarded; retries never re-encrypt it.
/// # Safety
/// Exclusive initialized sender, readable initialized descriptors/APDUs, initialized writable
/// scratch and aligned output, disjoint and live through return. Retained key stays immutable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_r_session_sender_prepare(
    pointer: *mut c_void,
    length: usize,
    input: *const OpenIec61850RSessionPayload,
    count: usize,
    scratch: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> i32 {
    status((|| {
        let s = unsafe { state(pointer, length)? };
        let writes = [
            region(pointer.cast::<u8>(), length).ok_or(ARG)?,
            s.packet,
            region(scratch, capacity).ok_or(ARG)?,
            region(written, 1).ok_or(ARG)?,
            s.key_region,
        ];
        if !separate(&writes) || capacity == 0 {
            return Err(ARG);
        }
        let mut values = [EMPTY_PAYLOAD; MAX_PAYLOADS];
        unsafe {
            payloads(input, count, s.limits, &writes, &mut values)?;
        }
        let n = s
            .sender
            .prepare(&values[..count], s.key.provider(), s.limits, unsafe {
                slice::from_raw_parts_mut(scratch, capacity)
            })
            .map_err(error)?;
        unsafe {
            written.write(n);
        }
        Ok(())
    })())
}
/// Copy pending length/next sequence; neither packet bytes nor key bytes are exposed.
/// # Safety
/// Exclusive initialized sender and aligned output disjoint from arena/packet/key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_r_session_sender_info(
    pointer: *mut c_void,
    length: usize,
    out: *mut OpenIec61850RSessionSenderInfo,
) -> i32 {
    status((|| {
        let s = unsafe { state(pointer, length)? };
        let output = region(out, 1).ok_or(ARG)?;
        disjoint_from(
            output,
            &[
                region(pointer.cast::<u8>(), length).ok_or(ARG)?,
                s.packet,
                s.key_region,
            ],
        )?;
        let next = s.sender.next_sequence();
        unsafe {
            out.write(OpenIec61850RSessionSenderInfo {
                pending_octets: s.sender.pending().map_or(0, <[u8]>::len),
                has_next_sequence: u8::from(next.is_some()),
                next_sequence: next.unwrap_or(0),
            });
        }
        Ok(())
    })())
}
struct Driver {
    callback: unsafe extern "C" fn(*mut c_void, *const u8, usize) -> isize,
    context: *mut c_void,
}
impl DatagramPort for Driver {
    type Error = DriverError;
    fn transmit(&mut self, bytes: &[u8]) -> Result<DatagramTransmit, Self::Error> {
        let result = unsafe { (self.callback)(self.context, bytes.as_ptr(), bytes.len()) };
        if result == -1 {
            Ok(DatagramTransmit::WouldBlock)
        } else if usize::try_from(result) == Ok(bytes.len()) {
            Ok(DatagramTransmit::Sent)
        } else {
            Err(DriverError)
        }
    }
    fn receive(&mut self, _: &mut [u8]) -> Result<DatagramReceive, Self::Error> {
        Ok(DatagramReceive::WouldBlock)
    }
}
/// Attempt exactly one original complete datagram send. sent=0 for would-block, 1 for sent.
/// Short sends/driver failure return OPERATION_FAILED and retain the exact pending packet.
/// # Safety
/// Exclusive initialized sender and aligned sent output outside arena/packet/key. Callback
/// context is disjoint from all borrowed regions; callback obeys its non-reentrant contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_r_session_sender_flush(
    pointer: *mut c_void,
    length: usize,
    callback: OpenIec61850RSessionTransmit,
    context: *mut c_void,
    sent: *mut u8,
) -> i32 {
    status((|| {
        let callback = callback.ok_or(ARG)?;
        let s = unsafe { state(pointer, length)? };
        let excluded = [
            region(pointer.cast::<u8>(), length).ok_or(ARG)?,
            s.packet,
            s.key_region,
        ];
        disjoint_from(region(sent, 1).ok_or(ARG)?, &excluded)?;
        if !context.is_null() {
            disjoint_from(region(context.cast::<u8>(), 1).ok_or(ARG)?, &excluded)?;
            disjoint_from(
                region(context.cast::<u8>(), 1).ok_or(ARG)?,
                &[region(sent, 1).ok_or(ARG)?],
            )?;
        }
        let result = s
            .sender
            .flush(&mut Driver { callback, context })
            .map_err(|e| match e {
                openiec61850_r_session::SessionSendError::Session(e) => error(e),
                openiec61850_r_session::SessionSendError::Transport(_) => FAILED,
            })?;
        unsafe {
            sent.write(u8::from(result == DatagramTransmit::Sent));
        }
        Ok(())
    })())
}
/// Explicitly discard pending output without recycling its sequence/nonce.
/// # Safety
/// Exclusive initialized original sender, with stable packet/key storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_r_session_sender_discard(
    pointer: *mut c_void,
    length: usize,
) -> i32 {
    status((|| {
        unsafe { state(pointer, length)? }.sender.discard_pending();
        Ok(())
    })())
}
/// Explicitly replace key/nonce epoch after draining/discarding pending output. Same key ID
/// requires different key bytes. The prefix strictly advances, kind/limits/wire stay fixed.
/// Replacement key storage is borrowed only on success; old key borrow then ends.
/// # Safety
/// Exclusive initialized sender; immutable replacement key disjoint from arena/packet and live
/// until next replacement/deinit. Old retained key remains immutable through this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_r_session_sender_rekey(
    pointer: *mut c_void,
    length: usize,
    epoch: OpenIec61850RSessionSenderEpoch,
) -> i32 {
    status((|| {
        let s = unsafe { state(pointer, length)? };
        let r = region(epoch.security.key.data, epoch.security.key.length).ok_or(ARG)?;
        disjoint_from(
            r,
            &[region(pointer.cast::<u8>(), length).ok_or(ARG)?, s.packet],
        )?;
        let header = header(epoch.header)?;
        if header.key_id != epoch.security.key_id {
            return Err(ARG);
        }
        unsafe {
            replacement(s.key_region, r, s.key.provider().key_id(), header.key_id)?;
        }
        let (key, key_region) = unsafe { key(epoch.security)? };
        s.sender
            .version()
            .validate_security(key.provider().profile())
            .map_err(error)?;
        s.sender.rekey(header, epoch.nonce_prefix).map_err(error)?;
        s.key = key;
        s.key_region = key_region;
        Ok(())
    })())
}
/// Release all borrows and clear the sender region. Keys/packet contents are not erased.
/// # Safety
/// Exact exclusive original sender region; no active callback or operation. Do not move it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_r_session_sender_deinit(
    pointer: *mut c_void,
    length: usize,
) -> i32 {
    status((|| {
        let _ = unsafe { state(pointer, length)? };
        unsafe {
            ptr::drop_in_place(pointer.cast::<State>());
            ptr::write_bytes(pointer.cast::<u8>(), 0, mem::size_of::<State>());
        }
        Ok(())
    })())
}
