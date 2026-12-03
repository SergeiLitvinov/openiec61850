//! Optional provider-neutral security boundaries for open-libiec61850.
//!
//! Standard baseline: IEC 62351-3:2023, Edition 2.0, and IEC 62351-9:2023, Edition 2.0.
//! Verification: `PROVISIONAL`.
//!
//! Protocol crates intentionally do not depend on this crate. Deployments opt into a security
//! profile and a concrete provider; no cryptographic implementation is built into the core.

pub mod certificate;
pub mod event;
#[cfg(feature = "rustls-ring")]
pub mod rustls;
#[cfg(feature = "stream")]
pub mod stream;
pub mod tls;
