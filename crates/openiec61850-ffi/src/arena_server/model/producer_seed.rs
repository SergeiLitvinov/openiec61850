//! Borrowed producer DataSet metadata over the original static definition/schema validators.
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARG, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as LIMIT, OpenIec61850Bytes, abi_support::region,
    ranges_overlap,
};
use core::slice;
use openiec61850_mms::server::{CallerMmsModelVersion, CallerNamedListIdentity};
/// Plain immutable static DataSet engineering; no registry mutation or source origin is implied.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaDataSetSeed {
    /// Complete DefineNamedVariableList request PDU, retained as declaration data, never transmitted.
    pub definition: OpenIec61850Bytes,
    /// One complete original base TypeDescription per ordered member (including repeated members).
    pub schemas: *const OpenIec61850Bytes,
    /// Ordered member/schema count, at most 1024 for the native producer profile.
    pub count: usize,
    /// Aggregate schema-array/definition/schema byte bound, 1..=16777216; shared spans count each time.
    pub maximum_source_bytes: usize,
}
pub(in crate::arena_server) fn disjoint(
    r: (*const u8, usize),
    protected: &[(*const u8, usize)],
) -> Result<(), i32> {
    if protected.iter().any(|p| ranges_overlap(r.0, r.1, p.0, p.1)) {
        Err(ARG)
    } else {
        Ok(())
    }
}
// SAFETY: externally readable span, validated for size/owner disjointness before this read.
pub(in crate::arena_server) unsafe fn bytes<'a>(v: OpenIec61850Bytes) -> &'a [u8] {
    if v.length == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(v.data, v.length) }
    }
}
impl OpenIec61850ArenaDataSetSeed {
    // SAFETY: input array and spans readable throughout validation/use; no concurrent mutation.
    pub(in crate::arena_server) unsafe fn validate(
        self,
        protected: &[(*const u8, usize)],
    ) -> Result<(), i32> {
        if self.count > 1024 || !(1..=16_777_216).contains(&self.maximum_source_bytes) {
            return Err(ARG);
        }
        let array = region(self.schemas, self.count).ok_or(ARG)?;
        let definition = region(self.definition.data, self.definition.length).ok_or(ARG)?;
        let mut total = array
            .1
            .checked_add(definition.1)
            .filter(|n| *n <= self.maximum_source_bytes)
            .ok_or(LIMIT)?;
        disjoint(array, protected)?;
        disjoint(definition, protected)?;
        for span in unsafe { self.rows() } {
            let r = region(span.data, span.length).ok_or(ARG)?;
            total = total
                .checked_add(r.1)
                .filter(|n| *n <= self.maximum_source_bytes)
                .ok_or(LIMIT)?;
            disjoint(r, protected)?;
        }
        Ok(())
    }
    pub(in crate::arena_server) unsafe fn rows<'a>(self) -> &'a [OpenIec61850Bytes] {
        if self.count == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(self.schemas, self.count) }
        }
    }
    pub(in crate::arena_server) unsafe fn bind(
        self,
        model: *mut core::ffi::c_void,
        length: usize,
        reference: &str,
    ) -> Result<(CallerMmsModelVersion, CallerNamedListIdentity), i32> {
        let s = unsafe { super::model_state(model, length) }.ok_or(STATE)?;
        let c = s.config;
        let definition = openiec61850_mms::server::definition_from_caller_types(
            unsafe { bytes(self.definition) },
            unsafe { self.rows() }.iter().map(|v| unsafe { bytes(*v) }),
            &s.model,
            super::variable_limits(c),
            super::type_limits(c),
        )
        .map_err(|_| STATE)?;
        let (identity, _) = openiec61850_mms::server::validate_caller_static_data_set(
            definition,
            reference,
            &s.model,
            &s.lists,
            openiec61850_mms::server::CallerMmsReadLimits {
                data: super::data_limits(c),
                max_response_bytes: c.maximum_pdu,
                max_projection_work: c.maximum_work,
                allow_branch_structure: false,
            },
        )
        .map_err(|_| STATE)?;
        Ok((s.model.version().ok_or(STATE)?, identity))
    }
}

/// Install an independently copied, global non-deletable static DataSet from plain C engineering.
/// Uses the original full-schema validator and projected registry transaction; no SCL handle,
/// allocation, model value mutation or live producer rebind is involved. Source may be released.
/// Requires an explicitly enabled model/list namespace. Failure preserves definitions and output.
/// # Safety
/// Readable source arrays/spans outside the original exclusive live model and aligned writable
/// identity output. Serialize engineering and all model/list/producer operations; no retained views.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_model_install_data_set_seed(
    model: *mut core::ffi::c_void,
    length: usize,
    seed: OpenIec61850ArenaDataSetSeed,
    out: *mut crate::OpenIec61850ArenaNamedListIdentity,
) -> i32 {
    crate::abi_support::boundary(|| {
        let owners = [
            region(model.cast::<u8>(), length).ok_or(ARG)?,
            region(out, 1).ok_or(ARG)?,
        ];
        if !crate::abi_support::separate(&owners) {
            return Err(ARG);
        }
        unsafe { seed.validate(&owners)? };
        let s = unsafe { super::model_state(model, length) }.ok_or(STATE)?;
        s.model.version().ok_or(STATE)?;
        let c = s.config;
        let definition = openiec61850_mms::server::definition_from_caller_types(
            unsafe { bytes(seed.definition) },
            unsafe { seed.rows() }.iter().map(|v| unsafe { bytes(*v) }),
            &s.model,
            super::variable_limits(c),
            super::type_limits(c),
        )
        .map_err(|_| STATE)?;
        let identity = s
            .lists
            .define_projected_bound_identity(
                &s.model,
                definition,
                None,
                false,
                openiec61850_mms::server::CallerMmsReadLimits {
                    data: super::data_limits(c),
                    max_response_bytes: c.maximum_pdu,
                    max_projection_work: c.maximum_work,
                    allow_branch_structure: false,
                },
            )
            .map_err(|e| match e {
                openiec61850_mms::server::CallerNamedListBindingError::Registry(
                    openiec61850_mms::server::CallerNamedListError::Storage { .. }
                    | openiec61850_mms::server::CallerNamedListError::Limit { .. }
                    | openiec61850_mms::server::CallerNamedListError::Model(_),
                ) => LIMIT,
                _ => STATE,
            })?;
        unsafe {
            out.write(crate::OpenIec61850ArenaNamedListIdentity {
                namespace: identity.namespace,
                slot: identity.slot,
                generation: identity.generation,
            });
        };
        Ok(())
    })
}
