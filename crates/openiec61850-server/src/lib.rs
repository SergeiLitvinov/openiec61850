//! Runtime-independent IEC 61850 server behavior.
//!
//! Standard baseline: IEC 61850-7-2:2010+A1:2020 CSV, Edition 2.1, and IEC
//! 61850-8-1:2011+A1:2020 CSV, Edition 2.1. Verification: `PROVISIONAL`.

#![cfg_attr(not(feature = "std"), no_std)]
extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod authorization;
pub mod connection_set;
pub mod control;
pub mod data_set;
pub mod fixed_connection;
pub mod fixed_model;
pub mod fixed_server;
pub mod ied;
pub mod logging;
pub use ied::IedServer;
#[cfg(feature = "std")]
pub use ied::StdIedServer;
pub mod report_control;
pub mod reporting;
pub mod scl_model;
pub mod service_tracking;
pub mod services;
pub mod setting_group;

/// Bounded association-owned file storage and services.
pub mod files;

/// SCL-bound GOOSE/SV publishers with explicit application-owned Ethernet delivery.
pub mod multicast;
