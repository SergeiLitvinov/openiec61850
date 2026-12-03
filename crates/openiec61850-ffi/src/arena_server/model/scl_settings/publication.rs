//! Explicit local activation through the original shared report/routed-log/history transaction.
use super::{ARG, LIMIT, STATE, activation, boundary, c_void, current, type_limits};
use crate::{
    OpenIec61850ArenaLcbCatalog, OpenIec61850ArenaLcbGroup, OpenIec61850ArenaModelPolicy,
    OpenIec61850ArenaSettingActivate, OpenIec61850Bytes, arena_server::reports::outbox::snapshots,
};
use core::slice;
use openiec61850_mms::journal::JournalLimits;
/// Atomically activate original SG/ActSG/LActTm with original RCB windows and routed LCB/journals.
/// The publication group contains distinct original owners; catalogs may explicitly deduplicate
/// shared journals and qualify current destinations. NULL catalogs uses the plain group profile.
/// Zero LCBs supports report-only publication with nonzero streams and NULL catalogs. No empty
/// publication or implicit history/UTC/permissions is inferred. Complete model/window/log/history
/// admission precedes the required physical callback; refusal preserves retained participants.
/// Caller group maximum_batch covers every setting binding plus ActSG/LActTm. Directory row
/// scratch is unused by this local process operation; maximum_model_rows may be zero.
/// This does not lend owners already borrowed by a simultaneous MMS service; serialize calls.
/// No heap, transport, sampling, extra physical action or retained descriptor/reference is used.
/// # Safety
/// Original exclusive settings/model and all complete group/control/event/RCB/journal/catalog
/// extents are fixed/live/disjoint, except identical journal sharing admitted by catalog groups.
/// Every input/record/event/catalog/UTC span is outside owners and active callback context.
/// The callback obeys setting_activate's transient/refusal/no-reentry contract. Bind the supplied
/// association/generation to actual owners; no source provenance or numeric ID grants authority.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_scl_setting_activate_publication(
    arena: *mut c_void,
    length: usize,
    group: u32,
    now: u64,
    utc: OpenIec61850Bytes,
    policy: OpenIec61850ArenaModelPolicy,
    publication: OpenIec61850ArenaLcbGroup,
    catalogs: *const OpenIec61850ArenaLcbCatalog,
    handler: OpenIec61850ArenaSettingActivate,
    context: *mut c_void,
) -> i32 {
    boundary(|| {
        let state = unsafe { current(arena, length)? };
        let handler = handler.ok_or(ARG)?;
        let group = u16::try_from(group).map_err(|_| ARG)?;
        if utc.length != 8
            || publication.count > 64
            || (!catalogs.is_null() && publication.count == 0)
        {
            return Err(ARG);
        }
        let base = [
            (arena, length),
            (state.model as *mut c_void, state.model_length),
            (publication.arena, publication.length),
        ];
        if !snapshots::regions_valid(&base)
            || !snapshots::array(&base, utc.data, utc.length)
            || (!catalogs.is_null() && !snapshots::array(&base, catalogs, publication.count))
        {
            return Err(ARG);
        }
        let extra = [(context, 1)];
        let extra = if context.is_null() {
            &[][..]
        } else {
            &extra[..]
        };
        let catalogs = if catalogs.is_null() {
            None
        } else {
            Some(unsafe { slice::from_raw_parts(catalogs, publication.count) })
        };
        unsafe {
            super::super::lcb_group::with_frame(
                base[0],
                base[1],
                policy,
                publication,
                catalogs,
                false,
                extra,
                |regions| {
                    if snapshots::array(regions, utc.data, utc.length) {
                        Ok(())
                    } else {
                        Err(ARG)
                    }
                },
                |frame, model| {
                    if state.runtime.activation_assignment_count() > frame.maximum_batch() {
                        return Err(LIMIT);
                    }
                    let utc: [u8; 8] = slice::from_raw_parts(utc.data, 8)
                        .try_into()
                        .map_err(|_| ARG)?;
                    let _scope = activation::prepare(state.activation);
                    let strategy = activation::strategy(state.activation);
                    let mut admit = activation::Handler {
                        callback: Some(handler),
                        context,
                        values: state.activation.values,
                        capacity: state.activation.count - 2,
                    };
                    let mut limits = model
                        .data_service_limits(
                            policy,
                            model.config.maximum_pdu,
                            JournalLimits::default(),
                        )
                        .write;
                    limits.max_candidate_bytes =
                        limits.max_candidate_bytes.min(state.activation.capacity);
                    super::super::lcb_group::with_publication(frame, |reports, logs, _| {
                        state
                            .runtime
                            .activate_routed_logs_with_candidates(
                                &mut model.model,
                                group,
                                now,
                                utc,
                                type_limits(model.config),
                                limits,
                                strategy.candidates,
                                strategy.encoded_values,
                                &mut admit,
                                reports,
                                logs,
                            )
                            .map(|_| ())
                            .map_err(|_| STATE)
                    })
                },
            )
        }
    })
}
