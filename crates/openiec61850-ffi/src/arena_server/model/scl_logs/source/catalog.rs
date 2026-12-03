//! Source-qualified catalog dispatch over the original multi-destination LG router.
use super::{ARG, STATE, boundary, c_void, journal, lcb, source};
use crate::{
    OpenIec61850ArenaLcbCatalog, OpenIec61850ArenaLcbEndpoint, OpenIec61850ArenaLogBinding,
    OpenIec61850ArenaModelPolicy, OpenIec61850ArenaServerRcbPolicy, OpenIec61850Bytes,
    arena_server::{rcb, reports::outbox::snapshots},
};
use core::slice;

/// Dispatch the complete caller-supplied destination catalog after checking its selected SCL
/// checkpoint. Count/selection and selected journal must match the captured original owners.
/// Uses the original catalog LG/process/history engine, including its permissions/leases and
/// atomic refusals. Alternate destinations retain local engineering, not implicit SCL lineage.
/// A DatSet/LogRef change outside tracked reconfiguration stales the selected checkpoint;
/// this call never repairs or automatically switches source receipts. No allocation or I/O.
/// # Safety
/// Original live serialized checkpoint/model/service/control/catalog/journal owners. All complete
/// regions disjoint except exact alternative journal/event sharing allowed by the original router.
/// Transient aligned input array, event/record/tag/policy descriptors and callback contexts outside
/// every owner, including checkpoint/journal-source storage. No reentry, concurrent access or views.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch_scl_log_catalog(
    server: *mut c_void,
    server_length: usize,
    now: u64,
    checkpoint: *const c_void,
    length: usize,
    policy: OpenIec61850ArenaModelPolicy,
    lcb_policy: OpenIec61850ArenaServerRcbPolicy,
    catalog: OpenIec61850ArenaLcbCatalog,
) -> i32 {
    boundary(|| {
        let s = unsafe { source(checkpoint, length)? };
        let owner = s.owner;
        if catalog.arena != owner.catalog
            || catalog.length != owner.catalog_length
            || catalog.count != s.catalog_count
        {
            return Err(STATE);
        }
        let protected = [
            (checkpoint.cast_mut(), length),
            (owner.journal_source.cast_mut(), owner.journal_source_length),
        ];
        let roots = [
            (server, server_length),
            (owner.model, owner.model_length),
            (owner.journal, owner.journal_length),
            protected[1],
            (owner.control, owner.control_length),
            (owner.service, owner.service_length),
            (owner.catalog, owner.catalog_length),
            protected[0],
        ];
        if !snapshots::regions_valid(&roots)
            || !snapshots::array(&roots, catalog.inputs, catalog.count)
        {
            return Err(ARG);
        }
        unsafe { s.check() }?;
        let inputs = unsafe { slice::from_raw_parts(catalog.inputs, catalog.count) };
        let selected = inputs.get(s.selected).ok_or(STATE)?;
        if (selected.journal.arena, selected.journal.length)
            != (owner.journal, owner.journal_length)
        {
            return Err(STATE);
        }
        // The common router admits all runtime owners/aliases. Add source-only regions here
        // before it can borrow a store or inspect any externally supplied event/tag descriptor.
        for input in inputs {
            if !snapshots::regions_valid(&[
                protected[0],
                protected[1],
                (input.journal.arena, input.journal.length),
            ]) || !snapshots::array(
                &protected,
                input.events.arena.cast::<u8>(),
                input.events.length,
            ) || !unsafe { rcb::events::validate(&protected, input.events) }
                || !journal::valid_dispatch_regions(&protected, policy, input.journal.read)
            {
                return Err(ARG);
            }
            let store = unsafe { journal::read_state(input.journal.arena, input.journal.length) }
                .ok_or(STATE)?;
            if !journal::valid_record(&protected, store.config, input.journal.record) {
                return Err(ARG);
            }
        }
        let bytes = |index| OpenIec61850Bytes {
            data: s.field(index).as_ptr(),
            length: s.field(index).len(),
        };
        let endpoint = OpenIec61850ArenaLcbEndpoint {
            arena: owner.service,
            length: owner.service_length,
            log: OpenIec61850ArenaLogBinding {
                arena: owner.control,
                length: owner.control_length,
                events: selected.events,
            },
            domain: bytes(0),
            logical_node: bytes(1),
            name: bytes(2),
            data_set: bytes(3),
            log_reference: bytes(4),
            policy: lcb_policy,
        };
        let status = unsafe {
            lcb::openiec61850_arena_server_dispatch_lcb_catalog_model(
                server,
                server_length,
                now,
                owner.model,
                owner.model_length,
                policy,
                endpoint,
                catalog,
            )
        };
        if status != 0 {
            return Err(status);
        }
        Ok(())
    })
}
