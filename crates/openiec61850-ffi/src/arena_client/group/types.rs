//! Additive caller-owned client group records; existing connection records are unchanged.
use super::{AdmissionLimits, OpenIec61850ArenaClientEvent, OpenIec61850ArenaClientIo, c_void};
/// Fixed caller slot capacity, admission policy and immutable group deadline.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaClientGroupConfig {
    /// Must be OPENIEC61850_ABI_VERSION_1.
    pub abi_version: u32,
    /// Caller slot capacity, 1..=64; no listener/socket is allocated.
    pub capacity: usize,
    /// Maximum attached resident connections, 1..=capacity.
    pub maximum_connections: usize,
    /// Maximum attached MMS Starting/Requested owners, 1..=maximum_connections.
    pub maximum_handshakes: usize,
    /// Complete retained buffer charge ceiling; positive, including stopped owners.
    pub maximum_buffered_octets: usize,
    /// Absolute deadline in the same monotonic domain as every member connection.
    pub deadline_ms: u64,
}
impl OpenIec61850ArenaClientGroupConfig {
    pub(super) const fn limits(self) -> AdmissionLimits {
        AdmissionLimits {
            max_connections: self.maximum_connections,
            max_handshakes: self.maximum_handshakes,
            max_buffered_octets: self.maximum_buffered_octets,
        }
    }
}
/// Existing client/driver owners retained until explicit detach; no ownership is destroyed.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaClientGroupMember {
    /// Original stable initialized exclusive client arena.
    pub arena: *mut c_void,
    /// Complete original client region length.
    pub length: usize,
    /// Promptly returning original callbacks. Neither driver nor arena may be shared concurrently.
    pub io: OpenIec61850ArenaClientIo,
    /// Complete exclusive mutable context region, zero only with a NULL context.
    pub context_bytes: usize,
    /// Declared complete retained buffer charge, at least arena length plus context_bytes.
    /// Include indirectly owned driver buffers; the library does not measure them.
    pub buffered_octets: usize,
}
/// Local slot incarnation; not authenticated remote peer identity or service authorization.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaClientGroupToken {
    /// Original group arena address, compared only; token expires at group deinit.
    pub owner: *const c_void,
    /// Original group slot, 0..capacity.
    pub slot: usize,
    /// Nonzero incarnation; stale tokens fail after detach/reuse. Never wraps.
    pub generation: u64,
}
/// One shared-scheduler turn; a member error does not become another member's error.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaClientGroupEvent {
    /// One if an original member was polled; zero on idle or a group stop.
    pub has_connection: u32,
    /// Local original member incarnation; inspect only when has_connection is one.
    pub token: OpenIec61850ArenaClientGroupToken,
    /// Original client_poll return code; group polling itself returns OK for a valid member turn.
    pub member_status: i32,
    /// Unmodified original connection event and retained decision/reply metadata.
    pub event: OpenIec61850ArenaClientEvent,
    /// Group stop: 0 none, 1 deadline, 2 clock regression, 3 cancellation, 4 admission.
    pub failure_kind: u32,
}
/// Coherent local resident-owner accounting; no remote identity or physical storage proof.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaClientGroupInfo {
    /// Attached resident owners, including locally stopped members.
    pub connections: usize,
    /// Current original MMS Starting/Requested owners.
    pub handshakes: usize,
    /// Sum of declared retained charges, including stopped owners.
    pub buffered_octets: usize,
    /// Locally enabled slots; external connection failures are observed on their next turn.
    pub eligible: usize,
    /// Fixed allocated slot capacity.
    pub capacity: usize,
    /// Same group stop-kind values as the group event; zero while the group is live.
    pub failure_kind: u32,
}
