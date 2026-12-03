//! Durable nonce-source admission; delegates to the original sender/crypto implementation.
use super::{
    ARG, FAILED, OpenIec61850RSessionSenderConfig, OpenIec61850RSessionSenderEpoch, Region, c_void,
    disjoint_from, error, header, initialize, key, region, replacement, state, status,
};
use openiec61850_r_session::{NonceEpochSource, SessionEpochError};
/// Try one durable globally coordinated eight-byte nonce-prefix allocation. output is borrowed
/// only through this call. Return1 only after durable commit,0 for WouldBlock,other=failure.
/// Never reenter, unwind, retain output, recycle or wrap epochs. Coordinate all users of the
/// same AES key, including different key IDs/kinds/devices. Lost allocations remain consumed.
/// Storage/anti-rollback is a backend obligation; receiver replay generation stays separate.
pub type OpenIec61850RSessionReserveEpoch =
    Option<unsafe extern "C" fn(*mut c_void, *mut u8) -> i32>;
#[derive(Clone, Copy)]
pub(super) struct EpochSource {
    pub(super) reserve: unsafe extern "C" fn(*mut c_void, *mut u8) -> i32,
    pub(super) context: *mut c_void,
    pub(super) ready: *mut u8,
}
impl NonceEpochSource for EpochSource {
    type Error = i32;
    fn reserve_epoch(&mut self) -> Result<Option<[u8; 8]>, i32> {
        let mut prefix = [0; 8];
        match unsafe { (self.reserve)(self.context, prefix.as_mut_ptr()) } {
            0 => Ok(None),
            1 => Ok(Some(prefix)),
            code => Err(code),
        }
    }
}
impl EpochSource {
    pub(super) fn validate(self, excluded: &[Region]) -> Result<(), i32> {
        let ready = region(self.ready, 1).ok_or(ARG)?;
        disjoint_from(ready, excluded)?;
        if !self.context.is_null() {
            let context = region(self.context.cast::<u8>(), 1).ok_or(ARG)?;
            disjoint_from(context, excluded)?;
            disjoint_from(context, &[ready])?;
        }
        Ok(())
    }
}
pub(super) fn epoch_failure(value: SessionEpochError<i32>) -> i32 {
    match value {
        SessionEpochError::Session(e) => error(e),
        SessionEpochError::Source(_) => FAILED,
    }
}
/// Initialize through one durable epoch reservation using the original sender and caller arena.
/// config.nonce_prefix must be zero; encrypted keys only. Static validation precedes callback.
/// ready0=WouldBlock with no new ownership,ready1=initialized. Failure preserves ready/regions,
/// though the source may have burned an allocation. Callback/context are not retained.
/// No entropy, hidden retry, storage implementation or receiver admission is installed.
/// # Safety
/// Original sender_init rules plus writable ready and callback context disjoint from all
/// arena/packet/key/input/output storage. Callback obeys ReserveEpoch's durable,non-reentrant,
/// non-unwinding contract. Externally serialize every access and destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_r_session_sender_init_reserved(
    pointer: *mut c_void,
    length: usize,
    config: OpenIec61850RSessionSenderConfig,
    reserve: OpenIec61850RSessionReserveEpoch,
    context: *mut c_void,
    ready: *mut u8,
) -> i32 {
    status((|| {
        if config.nonce_prefix != [0; 8] {
            return Err(ARG);
        }
        let source = EpochSource {
            reserve: reserve.ok_or(ARG)?,
            context,
            ready,
        };
        unsafe {
            initialize(
                pointer,
                length,
                config,
                Some(source),
                super::SessionVersion::V2,
            )
        }
    })())
}
/// Replace a drained sender's key/epoch through one durable reservation. Existing policy is
/// retained: same key ID requires different key bytes; kind/limits/wire stay fixed.
/// epoch.nonce_prefix must be zero. ready0=WouldBlock/unchanged,ready1=complete replacement.
/// Source failure or non-advancing prefix preserves sender/key/ready; the epoch may still be
/// burned by the source. No receiver generation or persistent key storage is installed.
/// # Safety
/// Original rekey rules plus init_reserved's disjoint output/context and durable callback
/// contract. Old key stays immutable through return; new key borrow starts only on success.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_r_session_sender_rekey_reserved(
    pointer: *mut c_void,
    length: usize,
    epoch: OpenIec61850RSessionSenderEpoch,
    reserve: OpenIec61850RSessionReserveEpoch,
    context: *mut c_void,
    ready: *mut u8,
) -> i32 {
    status((|| {
        if epoch.nonce_prefix != [0; 8] {
            return Err(ARG);
        }
        let mut source = EpochSource {
            reserve: reserve.ok_or(ARG)?,
            context,
            ready,
        };
        let s = unsafe { state(pointer, length)? };
        let owned = region(pointer.cast::<u8>(), length).ok_or(ARG)?;
        let r = region(epoch.security.key.data, epoch.security.key.length).ok_or(ARG)?;
        disjoint_from(r, &[owned, s.packet])?;
        source.validate(&[owned, s.packet, s.key_region, r])?;
        let header = header(epoch.header)?;
        if header.key_id != epoch.security.key_id {
            return Err(ARG);
        }
        unsafe {
            replacement(s.key_region, r, s.key.provider().key_id(), header.key_id)?;
        }
        let (key, key_region) = unsafe { key(epoch.security)? };
        let installed = s
            .sender
            .rekey_reserved(header, key.provider(), &mut source)
            .map_err(epoch_failure)?;
        if installed {
            s.key = key;
            s.key_region = key_region;
        }
        unsafe {
            ready.write(u8::from(installed));
        }
        Ok(())
    })())
}
