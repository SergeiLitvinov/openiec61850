//! Detached domain-specific variable/type discovery through caller polling.
use super::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OPENIEC61850_STATUS_MALFORMED_INPUT, OPENIEC61850_STATUS_OPERATION_FAILED, OpenIec61850Bytes,
    OpenIec61850IedClient, OperationContext, boundary, deadline, handle, mem, output,
    ranges_overlap,
};
use openiec61850_mms::{
    client::discovery::{DiscoveryLimits, OnlineModel},
    variable_access::type_description::{TypeLimits, encode_type},
};
/// Whole-scan bounds. All fields must be nonzero within their documented maximum.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850DiscoveryLimits {
    /// Combined domain and variable directory requests, 1..256.
    pub pages: usize,
    /// Domains, 1..256.
    pub domains: usize,
    /// Variables across all domains, 1..4096.
    pub variables: usize,
    /// Retained type nodes; array element schema counts once, 1..65536.
    pub type_nodes: usize,
    /// Retained domain/variable/type-component name bytes, 1..1048576.
    pub identifier_bytes: usize,
    /// Complete encoded type metadata bytes, 1..16777216.
    pub type_bytes: usize,
}
/// Owned complete domain-specific variable/type snapshot; not an atomic peer snapshot.
/// Excludes VMD/association variables, data sets and inferred CDC/control semantics.
pub struct OpenIec61850Discovery {
    model: OnlineModel,
    schemas: Vec<Vec<Vec<u8>>>,
}
/// Borrowed variable metadata, valid until discovery snapshot destruction.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850DiscoveredVariable {
    /// Exact MMS item identifier; never normalized or used as a local path.
    pub name: OpenIec61850Bytes,
    /// Complete TypeDescription BER, not MMS Data BER.
    pub type_description: OpenIec61850Bytes,
    /// Peer MMS deletable flag, 0 or 1; no inferred application permission.
    pub deletable: u8,
}
pub(super) fn snapshot(
    model: OnlineModel,
    maximum: usize,
    context: OperationContext<'_>,
) -> Result<OpenIec61850Discovery, i32> {
    let mut schemas = Vec::with_capacity(model.domains().len());
    let mut total = 0usize;
    for domain in model.domains() {
        let mut variables = Vec::with_capacity(domain.variables().len());
        for variable in domain.variables() {
            context
                .checkpoint()
                .map_err(|_| OPENIEC61850_STATUS_OPERATION_FAILED)?;
            let mut encoded = Vec::new();
            encode_type(
                &variable.attributes().description,
                TypeLimits::default(),
                &mut encoded,
            )
            .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
            total = total
                .checked_add(encoded.len())
                .filter(|n| *n <= maximum)
                .ok_or(OPENIEC61850_STATUS_OPERATION_FAILED)?;
            variables.push(encoded);
        }
        schemas.push(variables);
    }
    Ok(OpenIec61850Discovery { model, schemas })
}
/// Queue full domain-specific variable/type discovery without I/O, operation=11.
/// First invoke ID and deadline remain stable across internal directory/type requests.
/// poll_event emits completion once; take_discovery detaches only the complete result.
/// Negative/quota failures after responses preserve the association; stop or malformed
/// transport disposes it. Reports are delivered through the installed bounded sink.
/// Accepted polling begins discard untaken snapshots. No callbacks for partial models,
/// hidden workers, retries, reconnects, edition inference or atomic peer snapshot claim.
/// # Safety
/// Exclusive live client; no callbacks may reenter or unwind across the boundary.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_discovery(
    client: *mut OpenIec61850IedClient,
    bounds: OpenIec61850DiscoveryLimits,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        if !(1..=256).contains(&bounds.pages)
            || !(1..=256).contains(&bounds.domains)
            || !(1..=4096).contains(&bounds.variables)
            || !(1..=65536).contains(&bounds.type_nodes)
            || !(1..=1_048_576).contains(&bounds.identifier_bytes)
            || !(1..=16_777_216).contains(&bounds.type_bytes)
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        super::polling::checkpoint(client, end)?;
        let scan = client
            .client
            .begin_discovery(
                DiscoveryLimits {
                    max_pages: bounds.pages,
                    max_domains: bounds.domains,
                    max_variables: bounds.variables,
                    max_type_nodes: bounds.type_nodes,
                    max_identifier_bytes: bounds.identifier_bytes,
                    ..Default::default()
                },
                end,
            )
            .map_err(|error| {
                client
                    .failure
                    .record(openiec61850_mms::ied::blocking::IedError::Discovery(error))
            })?;
        super::polling::register(client, 11, scan.initial_invoke_id(), end);
        client.discovery = Some(scan);
        client.discovery_maximum = bounds.type_bytes;
        Ok(())
    })
}
fn writable<T>(owner: *const u8, owner_size: usize, out: *mut T) -> Result<(), i32> {
    if out.is_null()
        || !out.is_aligned()
        || ranges_overlap(owner, owner_size, out.cast(), mem::size_of::<T>())
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    Ok(())
}
fn span(value: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: value.as_ptr(),
        length: value.len(),
    }
}
/// Move a successful discovery snapshot to caller ownership once, without I/O.
/// Pending/failed/already-taken results fail without changing out. Invalid out preserves result.
/// Views survive client destruction and expire only when discovery_destroy is called.
/// # Safety
/// Exclusive live client, aligned writable out disjoint from the client handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_take_discovery(
    client: *mut OpenIec61850IedClient,
    out: *mut *mut OpenIec61850Discovery,
) -> i32 {
    boundary(|| {
        writable(client.cast(), mem::size_of::<OpenIec61850IedClient>(), out)?;
        let client = unsafe { handle(client)? };
        if client.pending.is_some() {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        let result = client
            .discovery_result
            .take()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        unsafe { output(out, result) }
    })
}
/// Number of retained domains, including empty domains. No I/O; failure preserves out.
/// # Safety
/// Exclusive live snapshot; aligned writable out disjoint from its handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_discovery_domain_count(
    discovery: *mut OpenIec61850Discovery,
    out: *mut usize,
) -> i32 {
    boundary(|| {
        writable(
            discovery.cast(),
            mem::size_of::<OpenIec61850Discovery>(),
            out,
        )?;
        let result = unsafe { handle(discovery)? }.model.domains().len();
        unsafe {
            out.write(result);
        }
        Ok(())
    })
}
/// Exact zero-based domain name as a borrowed snapshot view. No I/O.
/// # Safety
/// Exclusive live snapshot; aligned writable out disjoint from its handle and owned views.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_discovery_domain_name(
    discovery: *mut OpenIec61850Discovery,
    domain: usize,
    out: *mut OpenIec61850Bytes,
) -> i32 {
    boundary(|| {
        writable(
            discovery.cast(),
            mem::size_of::<OpenIec61850Discovery>(),
            out,
        )?;
        let discovery = unsafe { handle(discovery)? };
        let domain = discovery
            .model
            .domains()
            .get(domain)
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        unsafe {
            out.write(span(domain.name()));
        }
        Ok(())
    })
}
/// Number of variables in one zero-based domain. No I/O; failure preserves out.
/// # Safety
/// Exclusive live snapshot; aligned writable out disjoint from its handle and owned views.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_discovery_variable_count(
    discovery: *mut OpenIec61850Discovery,
    domain: usize,
    out: *mut usize,
) -> i32 {
    boundary(|| {
        writable(
            discovery.cast(),
            mem::size_of::<OpenIec61850Discovery>(),
            out,
        )?;
        let discovery = unsafe { handle(discovery)? };
        let count = discovery
            .model
            .domains()
            .get(domain)
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?
            .variables()
            .len();
        unsafe {
            out.write(count);
        }
        Ok(())
    })
}
/// Zero-based variable item, complete type schema and MMS deletable flag. No I/O.
/// # Safety
/// Exclusive live snapshot; aligned writable out disjoint from its handle and owned views.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_discovery_variable(
    discovery: *mut OpenIec61850Discovery,
    domain: usize,
    variable: usize,
    out: *mut OpenIec61850DiscoveredVariable,
) -> i32 {
    boundary(|| {
        writable(
            discovery.cast(),
            mem::size_of::<OpenIec61850Discovery>(),
            out,
        )?;
        let discovery = unsafe { handle(discovery)? };
        let item = discovery
            .model
            .domains()
            .get(domain)
            .and_then(|d| d.variables().get(variable))
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let schema = discovery
            .schemas
            .get(domain)
            .and_then(|d| d.get(variable))
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        unsafe {
            out.write(OpenIec61850DiscoveredVariable {
                name: span(item.name()),
                type_description: span(schema),
                deletable: u8::from(item.attributes().deletable),
            });
        }
        Ok(())
    })
}
/// Destroy a detached discovery snapshot; null is allowed. No network I/O.
/// # Safety
/// Unique live snapshot, destroy once with no outstanding view use or concurrent calls.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_discovery_destroy(discovery: *mut OpenIec61850Discovery) {
    if !discovery.is_null() {
        drop(unsafe { Box::from_raw(discovery) });
    }
}
