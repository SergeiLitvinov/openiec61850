//! Publishers bound to the same original graph and selected IED/AP as their server.
use super::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OpenIec61850IedServer, OpenIec61850L2Publisher, OpenIec61850PublisherConfig,
    OpenIec61850PublisherGooseTiming, boundary, output, prepare_with_timing,
};
use crate::{
    OpenIec61850SclEngineering,
    scl_runtime::{region, separate},
};

/// Attach a GOOSE/SV publisher to a graph-derived server using that exact original graph.
/// The selected control must belong to the server's original IED/AP, even when another IED
/// in the graph uses an identical MMS domain. Absent/foreign server origin returns INVALID_STATE.
/// Invalid control/profile/aliases refuse before installation; failure preserves out.
/// Shares the existing publisher engine, enable policy and prepare/discard/commit lifecycle.
/// The graph may be destroyed after success; server must outlive publisher. No frame is sent here.
/// # Safety
/// Exclusive live server, immutable graph, aligned writable out, all disjoint; no concurrent
/// mutation/destruction. Do not overwrite a live publisher or reenter during callbacks.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_l2_publisher_create(
    server: *mut OpenIec61850IedServer,
    graph: *const OpenIec61850SclEngineering,
    config: OpenIec61850PublisherConfig,
    now: u64,
    out: *mut *mut OpenIec61850L2Publisher,
) -> i32 {
    boundary(|| unsafe { create(server, graph, config, now, out, None) })
}
/// Create a hosted GOOSE publisher using the exact server-owned SCL graph and an explicit
/// timing policy. Retains the original IED/AP/graph guards and GoEna authorization.
/// Curve/manual metadata uses the original schedulers and model/frame encoding path.
/// Not a freestanding model/codec API. Only config.protocol=1 is accepted.
/// Failure preserves out; invalid timing refuses before model installation.
/// # Safety
/// Same live, disjoint, exclusive ownership requirements as the original graph constructor.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_l2_publisher_create_timing(
    server: *mut OpenIec61850IedServer,
    graph: *const OpenIec61850SclEngineering,
    config: OpenIec61850PublisherConfig,
    timing: OpenIec61850PublisherGooseTiming,
    now_ms: u64,
    out: *mut *mut OpenIec61850L2Publisher,
) -> i32 {
    boundary(|| {
        timing.validate()?;
        unsafe { create(server, graph, config, now_ms, out, Some(&timing)) }
    })
}
unsafe fn create(
    server: *mut OpenIec61850IedServer,
    graph: *const OpenIec61850SclEngineering,
    config: OpenIec61850PublisherConfig,
    now: u64,
    out: *mut *mut OpenIec61850L2Publisher,
    timing: Option<&OpenIec61850PublisherGooseTiming>,
) -> Result<(), i32> {
    let regions = [
        region(server, 1).ok_or(ARGUMENT)?,
        region(graph, 1).ok_or(ARGUMENT)?,
        region(out, 1).ok_or(ARGUMENT)?,
    ];
    if !separate(&regions) {
        return Err(ARGUMENT);
    }
    let graph = unsafe { crate::scl_engineering::view(graph)? };
    let owner = server.addr();
    let server = unsafe { &mut *server };
    let origin = server.origin.as_ref().ok_or(STATE)?;
    if !graph.matches_origin(Some(&origin.graph)) {
        return Err(STATE);
    }
    let control = graph
        .document()
        .controls
        .get(config.control_index)
        .ok_or(ARGUMENT)?;
    if control.owner.ied != origin.ied || control.owner.access_point != origin.access_point {
        return Err(ARGUMENT);
    }
    let origin = origin.graph.clone();
    let publisher = prepare_with_timing(
        owner,
        server,
        graph.document(),
        config,
        now,
        Some(origin),
        timing,
    )?;
    unsafe { output(out, publisher) }
}
/// Check historical graph-instance provenance of a graph-derived publisher. A legacy XML
/// publisher or an identical independently parsed graph returns INVALID_STATE. This does not
/// validate current server configuration, authorization or delivery of prepared frames.
/// # Safety
/// Live publisher and immutable graph, disjoint and externally synchronized against destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_l2_publisher_check_engineering(
    publisher: *const OpenIec61850L2Publisher,
    graph: *const OpenIec61850SclEngineering,
) -> i32 {
    boundary(|| {
        let regions = [
            region(publisher, 1).ok_or(ARGUMENT)?,
            region(graph, 1).ok_or(ARGUMENT)?,
        ];
        if !separate(&regions) {
            return Err(ARGUMENT);
        }
        let graph = unsafe { crate::scl_engineering::view(graph)? };
        let publisher = unsafe { &*publisher };
        if graph.matches_origin(publisher.origin.as_ref()) {
            Ok(())
        } else {
            Err(STATE)
        }
    })
}
