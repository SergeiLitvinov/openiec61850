//! Unauthenticated unicast SNTP client (version 4 by default, explicit basic version 3), independently implemented from public
//! RFC 5905 sections 6–8/14 and RFC 4330 sections 3–5/8–9 (historical guidance).
//! No RFC reference code or upstream implementation is incorporated.
//! Verification: `PROVISIONAL` (local vectors and scoped pinned public-peer comparison;
//! production time accuracy and broader independent acceptance remain pending).
//! Caller clocks, connected datagrams and bounded polling; never sets a host clock.
#![no_std]
mod client;
mod schedule;
pub use schedule::{RecurringClient, ScheduleEvent, ScheduleLimits};
mod pool;
mod selection;
pub use pool::{ClientPool, PoolEvent, SourcePool};
pub use selection::{Observation, Selection, SelectionError, SelectionPolicy};
mod wire;
pub use client::{
    BorrowedClient, Client, ClientError, ClientLimits, ClientState, PollEvent, TimestampClock,
};
pub use wire::{
    NtpTimestamp, NtpVersion, ProtocolError, Reply, Sample, decode_reply,
    decode_reply_with_version, encode_request, encode_request_with_version,
};
