//! SCL-backed C publishers with explicit prepare/send/commit ownership.
use super::{
    CompatibilityPolicy, DocumentKind, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_INVALID_STATE, OPENIEC61850_STATUS_MALFORMED_INPUT,
    OPENIEC61850_STATUS_OPERATION_FAILED, OpenIec61850IedServer, OpenIec61850ModelInput,
    SclEdition, boundary, bytes, copy_result, handle, output, text,
};
use openiec61850_ethernet::{
    MacAddress,
    goose::GoosePublisherConfig,
    sampled_values::{SampleSynchronization, SampledValuesPublisherConfig},
};
use openiec61850_scl::engineering::{EngineeringDocument, EngineeringLimits};
use openiec61850_server::multicast::{SclGoosePublisher, SclSampledValuesPublisher};
use std::ffi::c_void;
mod engineering;
pub use engineering::*;
#[derive(Clone)]
enum Publisher {
    Goose(SclGoosePublisher),
    GooseCurve(Box<SclGoosePublisher<32>>),
    GooseManual(SclGoosePublisher),
    Sample(SclSampledValuesPublisher),
}
/// Publisher with one pending frame. Its associated server must remain alive until destruction.
pub struct OpenIec61850L2Publisher {
    origin: Option<std::sync::Arc<()>>,
    owner: usize,
    source: MacAddress,
    engine: Publisher,
    pending: Option<Publisher>,
    frame: Vec<u8>,
}
/// Explicit publication policy. SCL supplies destination, VLAN, APPID, data set and confRev.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850PublisherConfig {
    /// 1=GOOSE,2=SV.
    pub protocol: u32,
    /// Control index in the SCL engineering graph, not a guessed instance suffix.
    pub control_index: usize,
    /// Source unicast MAC, required and nonzero.
    pub source: [u8; 6],
    /// GOOSE minimum retransmission interval in ms.
    pub goose_minimum_ms: u64,
    /// GOOSE maximum retransmission interval in ms.
    pub goose_maximum_ms: u64,
    /// SV sample period in ns.
    pub sample_period_ns: u64,
    /// SV sample counter modulus.
    pub sample_count_wrap: u32,
    /// SV synchronization 0=none,1=local,2=global,5..254=identified local clock; caller must supply true clock status.
    pub synchronization: u32,
}
/// Additional hosted SCL GOOSE timing policy; existing publisher configuration is unchanged.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850PublisherGooseTiming {
    /// 0=bounded exponential, 1=explicit curve, 2=manual.
    pub mode: u32,
    /// Nonzero scheduled TTL multiplier. Manual TTL is supplied per preparation.
    pub time_allowed_to_live_multiplier: u32,
    /// 1..32 in curve mode; zero otherwise. Unused entries must be zero.
    pub interval_count: usize,
    /// Delays after transmissions, within the publisher configuration's interval bounds.
    /// Last entry repeats. Data changes/re-enable restart the curve.
    pub intervals_ms: [u64; 32],
}
impl OpenIec61850PublisherGooseTiming {
    fn validate(&self) -> Result<(), i32> {
        if self.mode > 2
            || self.time_allowed_to_live_multiplier == 0
            || self.interval_count > 32
            || (self.mode == 1) != (self.interval_count != 0)
            || self.intervals_ms[self.interval_count..]
                .iter()
                .any(|&n| n != 0)
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        Ok(())
    }
}
/// Acquire one SV sample into caller-provided output; nonnegative length or negative error.
/// Called at most SCL nofASDU times per prepare. Acquisition must be repeatable after discard.
pub type OpenIec61850SampleCallback =
    Option<unsafe extern "C" fn(*mut c_void, u16, u64, *mut u8, usize) -> isize>;
/// Attach SCL control attributes and create a publisher over this server's live data set.
/// GoEna/SvEna starts false; explicitly update/authorize the live enable attribute before use.
/// # Safety
/// Live exclusive server and readable input spans; disjoint writable out. Server must outlive publisher.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_l2_publisher_create(
    server: *mut OpenIec61850IedServer,
    input: OpenIec61850ModelInput,
    config: OpenIec61850PublisherConfig,
    now: u64,
    out: *mut *mut OpenIec61850L2Publisher,
) -> i32 {
    boundary(|| {
        if out.is_null() || !out.is_aligned() {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let xml = unsafe { bytes(input.xml, 4 * 1024 * 1024)? };
        let kind = DocumentKind::from_extension(&unsafe { text(input.kind, 4)? })
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let edition = match input.edition {
            1 => SclEdition::Edition1,
            20 => SclEdition::Edition2_0,
            21 => SclEdition::Edition2_1,
            22 => SclEdition::Edition2_2,
            _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
        };
        let graph = EngineeringDocument::parse(
            &xml,
            kind,
            CompatibilityPolicy::Exact(edition),
            EngineeringLimits::default(),
        )
        .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
        let control = graph
            .controls
            .get(config.control_index)
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let ied = unsafe { text(input.ied, 129)? };
        let ap = unsafe { text(input.access_point, 129)? };
        if control.owner.ied != ied || control.owner.access_point != ap {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let owner = server.addr();
        let server = unsafe { handle(server)? };
        let publisher = prepare(owner, server, &graph, config, now, None)?;
        unsafe { output(out, publisher) }
    })
}
fn prepare(
    owner: usize,
    server: &mut OpenIec61850IedServer,
    graph: &EngineeringDocument,
    config: OpenIec61850PublisherConfig,
    now: u64,
    origin: Option<std::sync::Arc<()>>,
) -> Result<OpenIec61850L2Publisher, i32> {
    prepare_with_timing(owner, server, graph, config, now, origin, None)
}
fn prepare_with_timing(
    owner: usize,
    server: &mut OpenIec61850IedServer,
    graph: &EngineeringDocument,
    config: OpenIec61850PublisherConfig,
    now: u64,
    origin: Option<std::sync::Arc<()>>,
    timing: Option<&OpenIec61850PublisherGooseTiming>,
) -> Result<OpenIec61850L2Publisher, i32> {
    if let Some(timing) = timing {
        timing.validate()?;
        if config.protocol != 1 {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
    }
    let control = graph
        .controls
        .get(config.control_index)
        .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
    let revision = graph.nodes[control.node]
        .unsigned_attribute("confRev")
        .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?
        .unwrap_or(1);
    let source = MacAddress::new(config.source);
    if source.is_multicast() || config.source == [0; 6] {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    let engine = match config.protocol {
        1 => prepare_goose(server, graph, config, revision, now, timing)?,
        2 => {
            let synchronization = u8::try_from(config.synchronization)
                .ok()
                .and_then(SampleSynchronization::from_code)
                .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
            Publisher::Sample(
                SclSampledValuesPublisher::from_scl(
                    server.model_mut(),
                    graph,
                    config.control_index,
                    SampledValuesPublisherConfig {
                        configuration_revision: revision,
                        sample_period_ns: config.sample_period_ns,
                        sample_count_wrap: config.sample_count_wrap,
                        max_sample_octets: 1400,
                        synchronization,
                    },
                    now,
                )
                .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
            )
        }
        _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
    };
    Ok(OpenIec61850L2Publisher {
        origin,
        owner,
        source,
        engine,
        pending: None,
        frame: Vec::new(),
    })
}
fn prepare_goose(
    server: &mut OpenIec61850IedServer,
    graph: &EngineeringDocument,
    config: OpenIec61850PublisherConfig,
    revision: u32,
    now: u64,
    timing: Option<&OpenIec61850PublisherGooseTiming>,
) -> Result<Publisher, i32> {
    let policy = GoosePublisherConfig {
        configuration_revision: revision,
        minimum_interval_ms: config.goose_minimum_ms,
        maximum_interval_ms: config.goose_maximum_ms,
        time_allowed_to_live_multiplier: timing.map_or(2, |t| t.time_allowed_to_live_multiplier),
        simulation: false,
        needs_commissioning: false,
    };
    let publisher = match timing.map_or(0, |t| t.mode) {
        1 => {
            let timing = timing.ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
            let mut curve = timing.intervals_ms;
            curve[timing.interval_count..].fill(timing.intervals_ms[timing.interval_count - 1]);
            Publisher::GooseCurve(Box::new(
                SclGoosePublisher::from_scl_with_curve(
                    server.model_mut(),
                    graph,
                    config.control_index,
                    policy,
                    now,
                    curve,
                )
                .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
            ))
        }
        2 => Publisher::GooseManual(
            SclGoosePublisher::from_scl_manual(
                server.model_mut(),
                graph,
                config.control_index,
                policy,
                now,
            )
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
        ),
        _ => Publisher::Goose(
            SclGoosePublisher::from_scl(
                server.model_mut(),
                graph,
                config.control_index,
                policy,
                now,
            )
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
        ),
    };
    Ok(publisher)
}
/// Explicit trusted-local GoEna/SvEna update through the original publisher/model binding.
/// Only enabled=0/1 is accepted. Requires the original server; a prepared uncommitted frame
/// returns INVALID_STATE without changing enable state or discarding that frame. This is
/// application authorization, not a remote-policy bypass offered to an untrusted connection.
/// # Safety
/// Distinct live exclusive publisher/server handles; server outlives publisher. No concurrent
/// mutation, callbacks or destruction. Does not send a frame or acquire a sample.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_l2_publisher_set_enabled(
    publisher: *mut OpenIec61850L2Publisher,
    server: *mut OpenIec61850IedServer,
    enabled: u8,
) -> i32 {
    boundary(|| {
        use crate::scl_runtime::{region, separate};
        let regions = [
            region(publisher, 1).ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
            region(server, 1).ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
        ];
        if enabled > 1 || !separate(&regions) {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let owner = server.addr();
        let publisher = unsafe { &mut *publisher };
        if publisher.owner != owner {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        if publisher.pending.is_some() {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        let server = unsafe { &mut *server };
        match &publisher.engine {
            Publisher::Goose(engine) | Publisher::GooseManual(engine) => {
                engine.set_enabled(server.model_mut(), enabled == 1)
            }
            Publisher::GooseCurve(engine) => engine.set_enabled(server.model_mut(), enabled == 1),
            Publisher::Sample(engine) => engine.set_enabled(server.model_mut(), enabled == 1),
        }
        .map_err(|_| OPENIEC61850_STATUS_OPERATION_FAILED)
    })
}
/// Prepare at most one due frame; pending output is preserved without reacquiring on repeated calls.
/// now is milliseconds for GOOSE, nanoseconds for SV. Sample callback required only for SV.
/// Empty frame result means disabled/not yet due; no implicit network transmission occurs.
/// # Safety
/// Distinct live exclusive publisher/server handles with the original server, valid bounded callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_l2_publisher_prepare(
    publisher: *mut OpenIec61850L2Publisher,
    server: *mut OpenIec61850IedServer,
    now: u64,
    sample: OpenIec61850SampleCallback,
    context: *mut c_void,
) -> i32 {
    boundary(|| unsafe { prepare_frame(publisher, server, now, sample, context, None) })
}
/// Prepare one manual SCL/model GOOSE frame with explicit nonzero TTL.
/// Only manual publishers are accepted. Pending bytes remain unchanged on repeated calls,
/// even if now/TTL/model have changed. Use existing frame/commit/destroy functions.
/// Wrong mode/zero TTL/aliases refuse without mutation. No frame is sent here.
/// # Safety
/// Distinct live exclusive publisher/original-server handles; server outlives publisher.
/// No concurrent/reentrant access, mutation or destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_l2_publisher_prepare_manual(
    publisher: *mut OpenIec61850L2Publisher,
    server: *mut OpenIec61850IedServer,
    now_ms: u64,
    ttl_ms: u32,
) -> i32 {
    boundary(|| unsafe {
        prepare_frame(
            publisher,
            server,
            now_ms,
            None,
            core::ptr::null_mut(),
            Some(ttl_ms),
        )
    })
}
unsafe fn prepare_frame(
    publisher: *mut OpenIec61850L2Publisher,
    server: *mut OpenIec61850IedServer,
    now: u64,
    sample: OpenIec61850SampleCallback,
    context: *mut c_void,
    manual_ttl: Option<u32>,
) -> Result<(), i32> {
    use crate::scl_runtime::{region, separate};
    let regions = [
        region(publisher, 1).ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
        region(server, 1).ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
    ];
    if !separate(&regions) {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    let owner = server.addr();
    let publisher = unsafe { handle(publisher)? };
    if owner != publisher.owner {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    if matches!(publisher.engine, Publisher::GooseManual(_)) != manual_ttl.is_some()
        || manual_ttl == Some(0)
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    if publisher.pending.is_some() {
        return Ok(());
    }
    let server = unsafe { handle(server)? };
    let mut candidate = publisher.engine.clone();
    let frame = match &mut candidate {
        Publisher::Goose(engine) => engine.next_frame(server.model(), publisher.source, now),
        Publisher::GooseCurve(engine) => engine.next_frame(server.model(), publisher.source, now),
        Publisher::GooseManual(engine) => engine.next_manual_frame(
            server.model(),
            publisher.source,
            now,
            manual_ttl.unwrap_or(0),
        ),
        Publisher::Sample(engine) => {
            let sample = sample.ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
            engine.next_frame(
                server.model(),
                publisher.source,
                now,
                |count, time, _, buffer| {
                    let result =
                        unsafe { sample(context, count, time, buffer.as_mut_ptr(), buffer.len()) };
                    usize::try_from(result).map_err(|_| "sample callback failed")
                },
            )
        }
    }
    .map_err(|_| OPENIEC61850_STATUS_OPERATION_FAILED)?;
    if let Some(frame) = frame {
        publisher.frame = frame;
        publisher.pending = Some(candidate);
    } else {
        publisher.engine = candidate;
        publisher.frame.clear();
    }
    Ok(())
}
/// Copy the complete prepared Ethernet frame without advancing counters or reacquiring samples.
/// # Safety
/// Live handle, valid mutually disjoint writable result extents.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_l2_publisher_frame(
    publisher: *mut OpenIec61850L2Publisher,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let value = unsafe { handle(publisher)? };
        unsafe { copy_result(publisher, &value.frame, buffer, capacity, required) }
    })
}
/// Commit counters after successful injection (sent=1), or discard pending preparation (sent=0).
/// Keep pending unchanged when retrying the identical frame after would-block.
/// # Safety
/// Live exclusive publisher handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_l2_publisher_commit(
    publisher: *mut OpenIec61850L2Publisher,
    sent: u8,
) -> i32 {
    boundary(|| {
        if sent > 1 {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let publisher = unsafe { handle(publisher)? };
        let candidate = publisher
            .pending
            .take()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        if sent == 1 {
            publisher.engine = candidate;
        }
        publisher.frame.clear();
        Ok(())
    })
}
/// Destroy publisher and discard unsent preparation; server remains caller-owned. Null allowed.
/// # Safety
/// Unique live handle, no concurrent/reentrant calls; destroy before its associated server.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_l2_publisher_destroy(
    publisher: *mut OpenIec61850L2Publisher,
) {
    if !publisher.is_null() {
        drop(unsafe { Box::from_raw(publisher) });
    }
}
