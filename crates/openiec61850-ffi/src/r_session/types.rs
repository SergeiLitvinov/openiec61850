//! Additive native descriptors; key bytes are never copied into library-owned storage.
use super::{OpenIec61850Bytes, c_void};
/// Original version-2 metadata; key timing fields are not local clock/deadline inputs.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850RSessionHeader {
    /// 1=GOOSE, 2=SV, 3=management, 4=tunneled.
    pub kind: u32,
    /// Complete sender sequence.
    pub sequence: u32,
    /// Explicit installed key ID.
    pub key_id: u32,
    /// Next-key metadata, passed through unchanged.
    pub time_of_next_key: u32,
    /// Next-key interval metadata, passed through unchanged.
    pub time_to_next_key: u16,
}
/// Trusted source and local key generation; not taken from packet metadata.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850RSessionScope {
    /// Application-admitted source identity, including address/port policy.
    pub source: u64,
    /// Exact installed key ID.
    pub key_id: u32,
    /// Local strictly advancing generation, including key-ID reuse protection.
    pub generation: u64,
}
/// Explicit borrowed key policy. Keep key immutable/stable and confidential while retained.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850RSessionSecurity {
    /// Installed key ID.
    pub key_id: u32,
    /// 0=none, 1=AES128-GCM, 2=AES256-GCM.
    pub encryption: u32,
    /// 0=none, 1/2/3=HMAC-SHA256-80/128/256, 5=V2 GMAC-128, 6/7/8=HMAC-SHA3-256 with 80/128/256-bit tags.
    pub signature: u32,
    /// Explicitly 1 only for completely unprotected lab traffic; otherwise zero.
    pub allow_unprotected: u8,
    /// AES requires 16/32 octets; HMAC-only requires 16..64. Unprotected requires NULL/zero.
    pub key: OpenIec61850Bytes,
}
/// Deterministic datagram/APDU and stack-table bounds.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850RSessionLimits {
    /// 31..65507 complete UDP payload octets.
    pub max_datagram_octets: usize,
    /// 1..64 elements; the wrapper uses a fixed 64-element stack table.
    pub max_payloads: usize,
    /// 1..65533 APDU octets per element.
    pub max_apdu_octets: usize,
}
/// Fixed explicit wire interpretation and resource policy; no receive-driven fallback.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850RSessionPolicy {
    /// 1=APDU bytes only (pinned receiver), 2=APDU bytes plus two (pinned publisher).
    pub payload_length: u32,
    /// 0=actual 32 HMAC256 bytes, 1=declare 16 but require/verify all 32 bytes.
    pub hmac256_length: u32,
    /// Complete resource policy.
    pub limits: OpenIec61850RSessionLimits,
}
/// Borrowed complete input APDU; descriptors/bytes survive only the prepare call.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850RSessionPayload {
    /// 1=GOOSE, 2=SV, 3=management, 4=tunneled; must agree with sender application kind.
    pub kind: u32,
    /// Zero/one simulation indication.
    pub simulation: u8,
    /// Exact application ID.
    pub app_id: u16,
    /// Nonempty complete APDU contents, not an Ethernet frame.
    pub apdu: OpenIec61850Bytes,
}
/// Construction input for one stable caller-storage sender.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850RSessionSenderConfig {
    /// Must be OPENIEC61850_ABI_VERSION_1.
    pub abi_version: u32,
    /// Initial sequence/key/application metadata.
    pub header: OpenIec61850RSessionHeader,
    /// Explicit immutable retained key policy.
    pub security: OpenIec61850RSessionSecurity,
    /// Fixed length/resource interpretation.
    pub policy: OpenIec61850RSessionPolicy,
    /// Globally unique key epoch; GCM nonce is prefix followed by sequence.
    pub nonce_prefix: [u8; 8],
    /// Exclusive initialized packet storage retained until deinit; do not access directly.
    pub packet: *mut u8,
    /// 1..65507 packet storage octets.
    pub packet_capacity: usize,
}
/// Construction input for one original source-bound receiver/window.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850RSessionReceiverConfig {
    /// Must be OPENIEC61850_ABI_VERSION_1.
    pub abi_version: u32,
    /// 1=GOOSE, 2=SV, 3=management, 4=tunneled; fixed for the receiver lifetime.
    pub kind: u32,
    /// Externally admitted original source and key epoch.
    pub scope: OpenIec61850RSessionScope,
    /// Explicit immutable retained key policy.
    pub security: OpenIec61850RSessionSecurity,
    /// Fixed length/resource interpretation.
    pub policy: OpenIec61850RSessionPolicy,
}
/// Query before allocating stable aligned initialized caller storage; no fixed Rust layout leaks.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850RSessionLayout {
    /// Sender region required octets.
    pub sender_bytes: usize,
    /// Sender region required alignment.
    pub sender_alignment: usize,
    /// Receiver region required octets.
    pub receiver_bytes: usize,
    /// Receiver region required alignment.
    pub receiver_alignment: usize,
}
/// Copied lifecycle metadata, without exposing packet/key pointers.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850RSessionSenderInfo {
    /// Exact retained pending packet octets, zero when idle.
    pub pending_octets: usize,
    /// Zero after sequence exhaustion, otherwise one.
    pub has_next_sequence: u8,
    /// Next unused sequence, zero if exhausted.
    pub next_sequence: u32,
}
/// Explicit replacement of one sender key/nonce epoch; wire/resource policy is retained.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850RSessionSenderEpoch {
    /// Same application kind; explicit first sequence and replacement key metadata.
    pub header: OpenIec61850RSessionHeader,
    /// Replacement immutable key storage, retained only on success.
    pub security: OpenIec61850RSessionSecurity,
    /// Must strictly exceed the previous big-endian prefix.
    pub nonce_prefix: [u8; 8],
}
/// Copied original receive epoch and committed replay watermark.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850RSessionReceiverInfo {
    /// Current trusted source/key generation.
    pub scope: OpenIec61850RSessionScope,
    /// Zero before the first committed packet, otherwise one.
    pub has_highest: u8,
    /// Highest committed sequence; zero if absent.
    pub highest: u32,
}
/// Replay checkpoint with the policy and source it belongs to. Serialize fields,
/// not the raw struct bytes. Persist with integrity and rollback protection.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850RSessionReplaySnapshot {
    /// Trusted source, key and generation.
    pub scope: OpenIec61850RSessionScope,
    /// Replay bitmap relative to highest.
    pub seen: u64,
    /// Highest sequence, or zero if absent.
    pub highest: u32,
    /// 1=GOOSE, 2=SV, 3=management, 4=tunneled.
    pub kind: u32,
    /// Protocol version 1 or 2.
    pub protocol_version: u32,
    /// Same numeric policy as RSessionSecurity.
    pub encryption: u32,
    /// Same numeric policy as RSessionSecurity.
    pub signature: u32,
    /// Same numeric policy as RSessionPolicy.
    pub payload_length: u32,
    /// Same numeric policy as RSessionPolicy.
    pub hmac256_length: u32,
    /// Zero if the window is empty, one if it has accepted a packet.
    pub has_highest: u8,
}
/// Consumer declined the whole packet; replay is unchanged and caller may retry it.
pub const OPENIEC61850_RSESSION_CONSUMER_REFUSED: i32 = 100;
/// One complete nonblocking datagram send: exact octet count=sent,-1=would block,other=failure.
/// No partial send, retained pointer, re-entry, blocking or unwinding is allowed.
pub type OpenIec61850RSessionTransmit =
    Option<unsafe extern "C" fn(*mut c_void, *const u8, usize) -> isize>;
/// Provisional whole-message callback. Return 1 only after complete consumer admission; 0
/// refuses with no replay commit, other values are callback failure. Do not retain pointers,
/// re-enter, block, unwind or mutate receiver/key/packet/workspace. Context must be disjoint.
/// APDU spans borrow the supplied workspace until callback return; copy application data if needed.
pub type OpenIec61850RSessionConsumer = Option<
    unsafe extern "C" fn(
        *mut c_void,
        *const OpenIec61850RSessionHeader,
        *const OpenIec61850RSessionPayload,
        usize,
    ) -> u8,
>;
/// One complete externally admitted datagram and provisional consumer admission.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850RSessionReceive {
    /// Trusted original source/key epoch, established outside packet parsing.
    pub scope: OpenIec61850RSessionScope,
    /// Complete datagram; the driver must reject truncated input before calling.
    pub packet: OpenIec61850Bytes,
    /// Exclusive initialized scratch, disjoint from packet/key/receiver/context.
    pub workspace: *mut u8,
    /// Scratch octets, at least the complete packet length.
    pub workspace_capacity: usize,
    /// Whole-message callback; pointers expire upon callback return.
    pub consumer: OpenIec61850RSessionConsumer,
    /// Caller-owned context disjoint from all borrowed regions.
    pub context: *mut c_void,
}

/// Whole-message admission with the proposed replay checkpoint. Return 1
/// after saving it atomically with application effects. Pointers are valid only
/// during the callback; other rules match RSessionConsumer.
pub type OpenIec61850RSessionCheckpointConsumer = Option<
    unsafe extern "C" fn(
        *mut c_void,
        *const OpenIec61850RSessionHeader,
        *const OpenIec61850RSessionPayload,
        usize,
        *const OpenIec61850RSessionReplaySnapshot,
    ) -> u8,
>;

/// One complete externally admitted datagram with checkpoint-aware admission.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850RSessionCheckpointReceive {
    /// Trusted source/key epoch.
    pub scope: OpenIec61850RSessionScope,
    /// Complete datagram from the admitted peer.
    pub packet: OpenIec61850Bytes,
    /// Exclusive decode workspace.
    pub workspace: *mut u8,
    /// Decode workspace length in bytes.
    pub workspace_capacity: usize,
    /// Whole-message checkpoint callback.
    pub consumer: OpenIec61850RSessionCheckpointConsumer,
    /// Caller context disjoint from all borrowed regions.
    pub context: *mut c_void,
}

/// Copy one complete datagram from the caller-admitted peer, without waiting.
/// Return its byte count, -1 if no packet is available, -2 if truncated, or another
/// negative value on driver failure. Do not retain the buffer, re-enter, block or unwind.
pub type OpenIec61850RSessionReadDatagram =
    Option<unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> isize>;

/// Caller-owned buffers and callbacks for one receiver poll.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850RSessionPoll {
    /// Trusted scope of the connected driver.
    pub scope: OpenIec61850RSessionScope,
    /// Writable storage for the complete datagram.
    pub packet: *mut u8,
    /// Packet buffer capacity in bytes.
    pub packet_capacity: usize,
    /// Separate initialized decode scratch.
    pub workspace: *mut u8,
    /// Scratch buffer capacity in bytes.
    pub workspace_capacity: usize,
    /// Nonblocking datagram reader.
    pub read: OpenIec61850RSessionReadDatagram,
    /// Driver context.
    pub read_context: *mut c_void,
    /// Provisional whole-message consumer.
    pub consumer: OpenIec61850RSessionConsumer,
    /// Consumer context.
    pub consumer_context: *mut c_void,
}

/// One nonblocking receive with checkpoint-aware admission.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850RSessionCheckpointPoll {
    /// Trusted scope of the connected driver.
    pub scope: OpenIec61850RSessionScope,
    /// Writable storage for the complete datagram.
    pub packet: *mut u8,
    /// Packet buffer capacity in bytes.
    pub packet_capacity: usize,
    /// Separate initialized decode scratch.
    pub workspace: *mut u8,
    /// Scratch buffer capacity in bytes.
    pub workspace_capacity: usize,
    /// Nonblocking datagram reader.
    pub read: OpenIec61850RSessionReadDatagram,
    /// Driver context.
    pub read_context: *mut c_void,
    /// Provisional whole-message consumer with the candidate replay checkpoint.
    pub consumer: OpenIec61850RSessionCheckpointConsumer,
    /// Consumer context.
    pub consumer_context: *mut c_void,
}
