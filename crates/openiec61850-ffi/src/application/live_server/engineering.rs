//! Graph-derived polling servers: explicit listener ownership and historical source provenance.
use super::{
    AdmissionLimits, Application, ApplicationClock, FixedMmsModel, FixedMmsServer,
    FixedServerLimits, IedServer, MmsListener, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_INVALID_STATE, OPENIEC61850_STATUS_OPERATION_FAILED, OpenIec61850Bytes,
    OpenIec61850Clock, OpenIec61850IedServer, OpenIec61850Listener, OpenIec61850ServerCallbacks,
    OwnedListener, SocketAddr, StdTcpListener, SystemMonotonicClock, boundary, output, text,
};
use crate::{OpenIec61850SclEngineering, OpenIec61850SclEngineeringModelSelection};

/// Construct a polling IED server from this exact engineering graph and an application listener.
/// Applies the same limits, policy and ownership as create_transport; performs no system bind,
/// accept, worker start or subscription activation. Generation allocates; strict preparation
/// of original type/instance XML is shared within the graph. Each server owns fresh live state.
/// The graph/name spans may be released after success.
/// Arguments and model are validated before listener ownership transfers; failure preserves out.
/// # Safety
/// Immutable graph and readable selection spans, disjoint aligned writable out. Listener,
/// policy and clock contexts remain valid until server/streams are destroyed. All callbacks
/// must be bounded, serialized, non-reentrant and non-unwinding. Do not overwrite a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_ied_server_create_transport(
    graph: *const OpenIec61850SclEngineering,
    selection: OpenIec61850SclEngineeringModelSelection,
    listener: OpenIec61850Listener,
    clock: OpenIec61850Clock,
    maximum_clients: u32,
    callbacks: OpenIec61850ServerCallbacks,
    out: *mut *mut OpenIec61850IedServer,
) -> i32 {
    boundary(|| {
        if !(1..=64).contains(&maximum_clients)
            || callbacks.accept.is_none()
            || callbacks.authorize.is_none()
            || listener.accept.is_none()
            || listener.destroy.is_none()
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let clock = ApplicationClock::external(clock)?;
        let (model, origin) =
            unsafe { crate::scl_engineering::prepare_model(graph, selection, out)? };
        let value = construct(
            model,
            origin,
            OwnedListener::external(listener),
            clock,
            maximum_clients,
            callbacks,
        )?;
        unsafe { output(out, value) }
    })
}
fn construct(
    model: FixedMmsModel,
    origin: crate::scl_engineering::EngineeringModelOrigin,
    listener: OwnedListener,
    clock: ApplicationClock,
    maximum_clients: u32,
    callbacks: OpenIec61850ServerCallbacks,
) -> Result<OpenIec61850IedServer, i32> {
    let count =
        usize::try_from(maximum_clients).map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
    let limits = FixedServerLimits {
        admission: AdmissionLimits {
            max_connections: count,
            max_handshakes: count,
            max_buffered_octets: count * 8 * 1024 * 1024,
        },
        buffered_octets_per_connection: 8 * 1024 * 1024,
        handshake_timeout_ms: 5000,
        association_timeout_ms: 3_600_000,
        close_timeout_ms: 5000,
    };
    let server = FixedMmsServer::new(
        MmsListener::new(listener),
        model,
        Application {
            callbacks,
            files: false,
            audit: None,
        },
        limits,
    )
    .map_err(|_| OPENIEC61850_STATUS_OPERATION_FAILED)?;
    Ok(OpenIec61850IedServer {
        origin: Some(origin),
        server: IedServer::from_fixed(server),
        clock,
        polled: false,
    })
}
/// Construct a graph-derived polling IED server on an explicitly unsecured numeric TCP address.
/// Same source/model and callback contracts as the graph transport constructor. No worker is
/// started. Validates arguments/model before binding; out is preserved on failure.
/// # Safety
/// Live immutable graph, readable disjoint selection/address spans and aligned writable out.
/// Retained policy context outlives the server; callbacks are bounded, serialized and non-unwinding.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_ied_server_create_unsecured(
    graph: *const OpenIec61850SclEngineering,
    selection: OpenIec61850SclEngineeringModelSelection,
    address: OpenIec61850Bytes,
    maximum_clients: u32,
    callbacks: OpenIec61850ServerCallbacks,
    out: *mut *mut OpenIec61850IedServer,
) -> i32 {
    boundary(|| {
        use crate::scl_runtime::{region, separate};
        let regions = [
            region(address.data, address.length).ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
            region(out, 1).ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
        ];
        if !separate(&regions)
            || !(1..=64).contains(&maximum_clients)
            || callbacks.accept.is_none()
            || callbacks.authorize.is_none()
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let address: SocketAddr = unsafe { text(address, 128)? }
            .parse()
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let (model, origin) =
            unsafe { crate::scl_engineering::prepare_model(graph, selection, out)? };
        let listener =
            StdTcpListener::bind(address).map_err(|_| OPENIEC61850_STATUS_OPERATION_FAILED)?;
        let value = construct(
            model,
            origin,
            OwnedListener::system(listener),
            SystemMonotonicClock::new().into(),
            maximum_clients,
            callbacks,
        )?;
        unsafe { output(out, value) }
    })
}
/// Check historical source graph identity of a graph-derived IED server. Identical XML
/// reparsed elsewhere and legacy constructors return INVALID_STATE. Model edits do not
/// revoke historical origin; this is not schema freshness or authorization to operate.
/// # Safety
/// Live server and immutable graph, disjoint and externally synchronized against mutation/destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_check_engineering(
    server: *const OpenIec61850IedServer,
    graph: *const OpenIec61850SclEngineering,
) -> i32 {
    boundary(|| {
        use crate::scl_runtime::{region, separate};
        let regions = [
            region(server, 1).ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
            region(graph, 1).ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
        ];
        if !separate(&regions) {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let graph = unsafe { crate::scl_engineering::view(graph)? };
        let server = unsafe { &*server };
        if graph.matches_origin(server.origin.as_ref().map(|origin| &origin.graph)) {
            Ok(())
        } else {
            Err(OPENIEC61850_STATUS_INVALID_STATE)
        }
    })
}
