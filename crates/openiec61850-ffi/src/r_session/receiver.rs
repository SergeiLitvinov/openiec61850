//! Transactional whole-message admission over the original bounded receiver.
use super::{
    ARG, DriverError, FAILED, Key, LIMIT, MAX_PAYLOADS, OPENIEC61850_ABI_VERSION_1,
    OPENIEC61850_RSESSION_CONSUMER_REFUSED, OpenIec61850Bytes, OpenIec61850RSessionPayload,
    OpenIec61850RSessionReceive, OpenIec61850RSessionReceiverConfig,
    OpenIec61850RSessionReceiverInfo, OpenIec61850RSessionScope, OpenIec61850RSessionSecurity,
    Region, STATE, SessionKind, SessionReceiver, arena, c_void, copied_header, disjoint_from,
    error, key, kind, mem, policy, ptr, region, replacement, scope, separate, slice, status,
    unused,
};
use super::{
    OpenIec61850RSessionCheckpointConsumer, OpenIec61850RSessionCheckpointPoll,
    OpenIec61850RSessionCheckpointReceive, OpenIec61850RSessionHeader, OpenIec61850RSessionPoll,
    OpenIec61850RSessionReplaySnapshot,
};
use openiec61850_platform::{DatagramPort, DatagramReceive, DatagramTransmit};
use openiec61850_r_session::{
    DecodedSession, Encryption, Hmac256LengthEncoding, PayloadLengthEncoding, ReplaySnapshot,
    SessionDatagramError, SessionReplaySnapshot, Signature,
};

type NonNullConsumer = unsafe extern "C" fn(
    *mut c_void,
    *const OpenIec61850RSessionHeader,
    *const OpenIec61850RSessionPayload,
    usize,
) -> u8;
const MAGIC: u64 = 0x6185_0a00_5253_5201;
#[repr(C)]
pub(super) struct State {
    magic: u64,
    length: usize,
    receiver: SessionReceiver,
    key: Key<'static>,
    key_region: Region,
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
/// Bind one fixed source, key and wire policy in stable caller storage. No allocation or I/O.
/// # Safety
/// Initialized aligned writable arena, immutable readable key, mutually disjoint and stable
/// until successful replacement/deinit. Externally synchronize; no concurrent access/re-entry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_r_session_receiver_init(
    pointer: *mut c_void,
    length: usize,
    config: OpenIec61850RSessionReceiverConfig,
) -> i32 {
    status(unsafe { initialize(pointer, length, config, super::SessionVersion::V2) })
}
/// Bind the original receiver/replay window to explicit version 1 or 2, without fallback.
/// V1 algorithm IDs must match the installed local key policy and encryption is refused.
/// # Safety
/// Identical initialized arena and retained immutable key rules as receiver_init.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_r_session_receiver_init_version(
    pointer: *mut c_void,
    length: usize,
    config: OpenIec61850RSessionReceiverConfig,
    protocol_version: u32,
) -> i32 {
    status((|| unsafe {
        initialize(pointer, length, config, super::version(protocol_version)?)
    })())
}
unsafe fn initialize(
    pointer: *mut c_void,
    length: usize,
    config: OpenIec61850RSessionReceiverConfig,
    version: super::SessionVersion,
) -> Result<(), i32> {
    (|| {
        let owned = arena::<State>(pointer, length)?;
        unsafe {
            unused(owned, MAGIC)?;
        }
        if config.abi_version != OPENIEC61850_ABI_VERSION_1
            || config.scope.key_id != config.security.key_id
        {
            return Err(ARG);
        }
        let r = region(config.security.key.data, config.security.key.length).ok_or(ARG)?;
        disjoint_from(r, &[owned])?;
        let (limits, wire) = policy(config.policy)?;
        let (key, key_region) = unsafe { key(config.security)? };
        let receiver = SessionReceiver::with_version(
            kind(config.kind)?,
            scope(config.scope),
            key.provider().profile(),
            wire,
            version,
            limits,
        )
        .map_err(error)?;
        unsafe {
            pointer.cast::<State>().write(State {
                magic: MAGIC,
                length,
                receiver,
                key,
                key_region,
            });
        }
        Ok(())
    })()
}
/// Validate/authenticate every payload before invoking the consumer once. Consumer return 1
/// commits replay; CONSUMER_REFUSED permits retry. Errors/refusal preserve replay and original packet;
/// workspace may change. Unprotected operation provides no authentication.
/// # Safety
/// Exclusive original receiver; complete readable packet and initialized writable scratch,
/// disjoint from arena/key/context. Callback obeys its lifetime/non-reentrant contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_r_session_receiver_receive(
    pointer: *mut c_void,
    length: usize,
    request: OpenIec61850RSessionReceive,
) -> i32 {
    let Some(callback) = request.consumer else {
        return ARG;
    };
    unsafe { receive(pointer, length, request, &Admission::Original(callback)) }
}

/// Authenticate a complete datagram and pass the candidate replay snapshot to the consumer.
/// # Safety
/// Same pointer and non-reentry rules as receiver_receive; the snapshot pointer
/// expires when the callback returns. Only return 1 after application admission.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_r_session_receiver_receive_checkpointed(
    pointer: *mut c_void,
    length: usize,
    request: OpenIec61850RSessionCheckpointReceive,
) -> i32 {
    if request.consumer.is_none() {
        return ARG;
    }
    unsafe {
        receive(
            pointer,
            length,
            OpenIec61850RSessionReceive {
                scope: request.scope,
                packet: request.packet,
                workspace: request.workspace,
                workspace_capacity: request.workspace_capacity,
                consumer: None,
                context: request.context,
            },
            &Admission::Checkpoint(request.consumer),
        )
    }
}

enum Admission {
    Original(NonNullConsumer),
    Checkpoint(OpenIec61850RSessionCheckpointConsumer),
}

unsafe fn receive(
    pointer: *mut c_void,
    length: usize,
    request: OpenIec61850RSessionReceive,
    admission: &Admission,
) -> i32 {
    status((|| {
        let s = unsafe { state(pointer, length)? };
        let packet = region(request.packet.data, request.packet.length).ok_or(ARG)?;
        let work = region(request.workspace, request.workspace_capacity).ok_or(ARG)?;
        let regions = [
            region(pointer.cast::<u8>(), length).ok_or(ARG)?,
            s.key_region,
            packet,
            work,
        ];
        if !separate(&regions) || request.packet.length == 0 || request.workspace_capacity == 0 {
            return Err(ARG);
        }
        if !request.context.is_null() {
            disjoint_from(
                region(request.context.cast::<u8>(), 1).ok_or(ARG)?,
                &regions,
            )?;
        }
        let mut result = Ok(());
        s.receiver
            .receive_admit(
                scope(request.scope),
                unsafe { slice::from_raw_parts(packet.0, packet.1) },
                s.key.provider(),
                unsafe { slice::from_raw_parts_mut(request.workspace, request.workspace_capacity) },
                |decoded, snapshot| {
                    result = unsafe { admit(decoded, snapshot, admission, request.context) };
                    result.is_ok()
                },
            )
            .map_err(error)?;
        result
    })())
}

unsafe fn admit(
    decoded: &DecodedSession<'_>,
    snapshot: SessionReplaySnapshot,
    admission: &Admission,
    context: *mut c_void,
) -> Result<(), i32> {
    let header = copied_header(decoded.header);
    let empty = OpenIec61850RSessionPayload {
        kind: 1,
        simulation: 0,
        app_id: 0,
        apdu: OpenIec61850Bytes {
            data: ptr::null(),
            length: 0,
        },
    };
    let mut values = [empty; MAX_PAYLOADS];
    let mut count = 0;
    for payload in decoded.payloads.clone() {
        if count == MAX_PAYLOADS {
            return Err(LIMIT);
        }
        values[count] = OpenIec61850RSessionPayload {
            kind: match payload.kind {
                SessionKind::Goose => 1,
                SessionKind::SampledValues => 2,
                SessionKind::Management => 3,
                SessionKind::Tunneled => 4,
            },
            simulation: u8::from(payload.simulation),
            app_id: payload.app_id,
            apdu: OpenIec61850Bytes {
                data: payload.apdu.as_ptr(),
                length: payload.apdu.len(),
            },
        };
        count += 1;
    }
    let decision = match admission {
        Admission::Original(callback) => unsafe {
            callback(context, &raw const header, values.as_ptr(), count)
        },
        Admission::Checkpoint(callback) => {
            let snapshot = copied_snapshot(snapshot);
            unsafe {
                callback.ok_or(ARG)?(
                    context,
                    &raw const header,
                    values.as_ptr(),
                    count,
                    &raw const snapshot,
                )
            }
        }
    };
    match decision {
        1 => Ok(()),
        0 => Err(OPENIEC61850_RSESSION_CONSUMER_REFUSED),
        _ => Err(FAILED),
    }
}

struct ReceiveDriver {
    read: unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> isize,
    context: *mut c_void,
}

fn copied_snapshot(snapshot: SessionReplaySnapshot) -> OpenIec61850RSessionReplaySnapshot {
    let replay = snapshot.replay;
    OpenIec61850RSessionReplaySnapshot {
        scope: OpenIec61850RSessionScope {
            source: replay.scope.source,
            key_id: replay.scope.key_id,
            generation: replay.scope.generation,
        },
        seen: replay.seen,
        highest: replay.highest.unwrap_or(0),
        has_highest: u8::from(replay.highest.is_some()),
        kind: match snapshot.kind {
            SessionKind::Goose => 1,
            SessionKind::SampledValues => 2,
            SessionKind::Management => 3,
            SessionKind::Tunneled => 4,
        },
        protocol_version: u32::from(snapshot.version.number()),
        encryption: match snapshot.security.encryption {
            Encryption::None => 0,
            Encryption::Aes128Gcm => 1,
            Encryption::Aes256Gcm => 2,
        },
        signature: match snapshot.security.signature {
            Signature::None => 0,
            Signature::HmacSha256_80 => 1,
            Signature::HmacSha256_128 => 2,
            Signature::HmacSha256_256 => 3,
            Signature::HmacSha3_256 => 8,
            Signature::HmacSha3_128 => 7,
            Signature::HmacSha3_80 => 6,
            Signature::AesGmac64 => 4,
            Signature::AesGmac128 => 5,
        },
        payload_length: match snapshot.wire.payload_length {
            PayloadLengthEncoding::ApduOnly => 1,
            PayloadLengthEncoding::ApduPlusTwo => 2,
        },
        hmac256_length: u32::from(
            snapshot.wire.hmac256_length == Hmac256LengthEncoding::Reported16,
        ),
    }
}

/// Copy the committed replay checkpoint.
/// # Safety
/// Exclusive receiver; aligned writable output disjoint from arena and key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_r_session_receiver_snapshot(
    pointer: *mut c_void,
    length: usize,
    out: *mut OpenIec61850RSessionReplaySnapshot,
) -> i32 {
    status((|| {
        let s = unsafe { state(pointer, length)? };
        disjoint_from(
            region(out, 1).ok_or(ARG)?,
            &[
                region(pointer.cast::<u8>(), length).ok_or(ARG)?,
                s.key_region,
            ],
        )?;
        unsafe { out.write(copied_snapshot(s.receiver.replay_snapshot())) };
        Ok(())
    })())
}

/// Restore a trusted, rollback-protected checkpoint into an empty receiver.
/// # Safety
/// Exclusive initialized receiver with its retained key valid throughout the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_r_session_receiver_restore(
    pointer: *mut c_void,
    length: usize,
    snapshot: OpenIec61850RSessionReplaySnapshot,
) -> i32 {
    status((|| {
        let s = unsafe { state(pointer, length)? };
        let snapshot = checked_snapshot(snapshot, s.receiver.replay_snapshot())?;
        s.receiver.restore_replay(snapshot).map_err(error)
    })())
}

/// Restore into an empty receiver against an independently trusted replay floor.
/// # Safety
/// Exclusive initialized receiver with its retained key valid throughout the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_r_session_receiver_restore_at_least(
    pointer: *mut c_void,
    length: usize,
    snapshot: OpenIec61850RSessionReplaySnapshot,
    floor: OpenIec61850RSessionReplaySnapshot,
) -> i32 {
    status((|| {
        let s = unsafe { state(pointer, length)? };
        let current = s.receiver.replay_snapshot();
        let snapshot = checked_snapshot(snapshot, current)?;
        let floor = checked_snapshot(floor, current)?;
        s.receiver
            .restore_replay_at_least(snapshot, floor)
            .map_err(error)
    })())
}

fn checked_snapshot(
    snapshot: OpenIec61850RSessionReplaySnapshot,
    current: SessionReplaySnapshot,
) -> Result<SessionReplaySnapshot, i32> {
    let expected = copied_snapshot(current);
    if snapshot.kind != expected.kind
        || snapshot.protocol_version != expected.protocol_version
        || snapshot.encryption != expected.encryption
        || snapshot.signature != expected.signature
        || snapshot.payload_length != expected.payload_length
        || snapshot.hmac256_length != expected.hmac256_length
    {
        return Err(ARG);
    }
    let highest = match snapshot.has_highest {
        0 if snapshot.highest == 0 => None,
        1 => Some(snapshot.highest),
        _ => return Err(ARG),
    };
    Ok(SessionReplaySnapshot {
        replay: ReplaySnapshot {
            scope: scope(snapshot.scope),
            highest,
            seen: snapshot.seen,
        },
        ..current
    })
}
impl DatagramPort for ReceiveDriver {
    type Error = DriverError;

    fn transmit(&mut self, _: &[u8]) -> Result<DatagramTransmit, Self::Error> {
        Err(DriverError)
    }
    fn receive(&mut self, buffer: &mut [u8]) -> Result<DatagramReceive, Self::Error> {
        match unsafe { (self.read)(self.context, buffer.as_mut_ptr(), buffer.len()) } {
            -1 => Ok(DatagramReceive::WouldBlock),
            -2 => Ok(DatagramReceive::Data {
                length: 0,
                truncated: true,
            }),
            count => Ok(DatagramReceive::Data {
                length: usize::try_from(count).map_err(|_| DriverError)?,
                truncated: false,
            }),
        }
    }
}

/// Poll the admitted peer once. On success received=0 for an empty queue and 1 after commit.
/// On error received is unchanged. A refused or truncated datagram leaves replay unchanged.
/// # Safety
/// Exclusive receiver, initialized writable packet/scratch/output and readable retained key.
/// These regions and the arena are mutually disjoint. Callback contexts must be disjoint
/// from them. Both callbacks obey their lifetime/non-reentrant contracts.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_r_session_receiver_poll(
    pointer: *mut c_void,
    length: usize,
    request: OpenIec61850RSessionPoll,
    received: *mut u8,
) -> i32 {
    let Some(consumer) = request.consumer else {
        return ARG;
    };
    unsafe {
        poll(
            pointer,
            length,
            request,
            received,
            &Admission::Original(consumer),
        )
    }
}

/// Poll once and pass the candidate replay checkpoint to the admission callback.
/// # Safety
/// Same buffer and callback rules as receiver_poll. The snapshot expires on callback
/// return. Return 1 only after admitting the message and its checkpoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_r_session_receiver_poll_checkpointed(
    pointer: *mut c_void,
    length: usize,
    request: OpenIec61850RSessionCheckpointPoll,
    received: *mut u8,
) -> i32 {
    if request.consumer.is_none() {
        return ARG;
    }
    unsafe {
        poll(
            pointer,
            length,
            OpenIec61850RSessionPoll {
                scope: request.scope,
                packet: request.packet,
                packet_capacity: request.packet_capacity,
                workspace: request.workspace,
                workspace_capacity: request.workspace_capacity,
                read: request.read,
                read_context: request.read_context,
                consumer: None,
                consumer_context: request.consumer_context,
            },
            received,
            &Admission::Checkpoint(request.consumer),
        )
    }
}

unsafe fn poll(
    pointer: *mut c_void,
    length: usize,
    request: OpenIec61850RSessionPoll,
    received: *mut u8,
    admission: &Admission,
) -> i32 {
    status((|| {
        let read = request.read.ok_or(ARG)?;
        let s = unsafe { state(pointer, length)? };
        let regions = [
            region(pointer.cast::<u8>(), length).ok_or(ARG)?,
            s.key_region,
            region(request.packet, request.packet_capacity).ok_or(ARG)?,
            region(request.workspace, request.workspace_capacity).ok_or(ARG)?,
            region(received, 1).ok_or(ARG)?,
        ];
        if !separate(&regions) || request.packet_capacity == 0 || request.workspace_capacity == 0 {
            return Err(ARG);
        }
        for context in [request.read_context, request.consumer_context] {
            if !context.is_null() {
                disjoint_from(region(context.cast::<u8>(), 1).ok_or(ARG)?, &regions)?;
            }
        }
        let mut driver = ReceiveDriver {
            read,
            context: request.read_context,
        };
        let mut result = Ok(());
        let accepted = s
            .receiver
            .poll_admit(
                &mut driver,
                scope(request.scope),
                s.key.provider(),
                unsafe { slice::from_raw_parts_mut(request.packet, request.packet_capacity) },
                unsafe { slice::from_raw_parts_mut(request.workspace, request.workspace_capacity) },
                |decoded, snapshot| {
                    result =
                        unsafe { admit(decoded, snapshot, admission, request.consumer_context) };
                    result.is_ok()
                },
            )
            .map_err(|e| match e {
                SessionDatagramError::Session(e) => error(e),
                SessionDatagramError::Transport(_) => FAILED,
            })?;
        result?;
        unsafe { received.write(u8::from(accepted == Some(true))) };
        Ok(())
    })())
}
/// Copy the original epoch and committed sequence watermark without exposing key storage.
/// # Safety
/// Exclusive initialized receiver and aligned output disjoint from arena/key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_r_session_receiver_info(
    pointer: *mut c_void,
    length: usize,
    out: *mut OpenIec61850RSessionReceiverInfo,
) -> i32 {
    status((|| {
        let s = unsafe { state(pointer, length)? };
        disjoint_from(
            region(out, 1).ok_or(ARG)?,
            &[
                region(pointer.cast::<u8>(), length).ok_or(ARG)?,
                s.key_region,
            ],
        )?;
        let scope = s.receiver.scope();
        let highest = s.receiver.highest();
        unsafe {
            out.write(OpenIec61850RSessionReceiverInfo {
                scope: OpenIec61850RSessionScope {
                    source: scope.source,
                    key_id: scope.key_id,
                    generation: scope.generation,
                },
                has_highest: u8::from(highest.is_some()),
                highest: highest.unwrap_or(0),
            });
        }
        Ok(())
    })())
}
/// Advance the same source to a strictly newer local generation. Reusing a key ID requires
/// different key bytes: local generation is not authenticated on the wire. Old packet traffic
/// must be rejected by installed keys/source admission. Policy/limits/application kind stay fixed.
/// # Safety
/// Exclusive initialized receiver and immutable replacement key outside its arena, stable
/// until replacement/deinit. Old retained key remains immutable through this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_r_session_receiver_rekey(
    pointer: *mut c_void,
    length: usize,
    new_scope: OpenIec61850RSessionScope,
    security: OpenIec61850RSessionSecurity,
) -> i32 {
    status((|| {
        let s = unsafe { state(pointer, length)? };
        let r = region(security.key.data, security.key.length).ok_or(ARG)?;
        disjoint_from(r, &[region(pointer.cast::<u8>(), length).ok_or(ARG)?])?;
        if new_scope.key_id != security.key_id {
            return Err(ARG);
        }
        unsafe {
            replacement(s.key_region, r, s.key.provider().key_id(), security.key_id)?;
        }
        let (key, key_region) = unsafe { key(security)? };
        s.receiver
            .rekey(scope(new_scope), key.provider().profile())
            .map_err(error)?;
        s.key = key;
        s.key_region = key_region;
        Ok(())
    })())
}
/// Release retained key storage and clear the receiver arena; key bytes are not erased.
/// # Safety
/// Exact exclusive original receiver region; no concurrent operation or active callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_r_session_receiver_deinit(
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
