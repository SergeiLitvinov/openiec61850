//! Copied event engineering from the original installed SGCB, without source authority.
use super::{ARG, LIMIT, boundary, c_void, current};
use crate::{
    OpenIec61850ArenaEventBinding, OpenIec61850ArenaListName,
    arena_server::reports::outbox::{candidates, snapshots},
};
use core::{mem, slice};
use openiec61850_mms::{
    caller_ied::rcb::TriggerOptions,
    variable_access::{BorrowedVariableSpecification, ObjectName},
};

/// Derive sparse activation event maps in DataSet order from explicit scoped member names.
/// `templates` supplies each member's AlternateAccess and declaration flags. Its source/index,
/// update flag, reference and reason are ignored in the result. Source indices come from the
/// original SGCB, DataSet indices from array positions; unrelated/private names are omitted.
/// Output selections borrow the original template BER bytes, which must outlive use of the map.
/// Every copied map is marked updated; destination references/reasons remain absent. Complete
/// model/DataSet/selection/report/log admission is still required before publication.
/// Reserves twice count * original assignment count comparisons before any output changes.
/// No heap, actuation, I/O or live state mutation. All outputs are preserved on failure.
/// # Safety
/// Original serialized setting/model owners and valid aligned external arrays/spans/output.
/// Complete inputs/outputs and owners are disjoint; nested immutable spans may share bytes.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_arguments,
    reason = "Explicit original owner and foreign array extents"
)]
#[allow(
    clippy::too_many_lines,
    reason = "Keep complete foreign-region admission before all output writes"
)]
pub unsafe extern "C" fn openiec61850_arena_scl_setting_event_map(
    arena: *mut c_void,
    length: usize,
    names: *const OpenIec61850ArenaListName,
    templates: *const OpenIec61850ArenaEventBinding,
    count: usize,
    maximum_comparisons: usize,
    output: *mut OpenIec61850ArenaEventBinding,
    capacity: usize,
    used: *mut usize,
) -> i32 {
    boundary(|| {
        if count > 1024 || capacity > 1024 {
            return Err(LIMIT);
        }
        let state = unsafe { current(arena, length) }?;
        let roots = [
            (arena, length),
            (state.model as *mut c_void, state.model_length),
            (
                output.cast(),
                capacity * mem::size_of::<OpenIec61850ArenaEventBinding>(),
            ),
            (used.cast(), mem::size_of::<usize>()),
            (
                names.cast_mut().cast(),
                count * mem::size_of::<OpenIec61850ArenaListName>(),
            ),
            (
                templates.cast_mut().cast(),
                count * mem::size_of::<OpenIec61850ArenaEventBinding>(),
            ),
        ];
        if !snapshots::regions_valid(&roots)
            || !snapshots::array(&roots[..2], output, capacity)
            || !snapshots::array(&roots[..2], used, 1)
            || !snapshots::array(&roots[..4], names, count)
            || !snapshots::array(&roots[..5], templates, count)
        {
            return Err(ARG);
        }
        let work = count
            .checked_mul(state.runtime.activation_assignment_count())
            .and_then(|n| n.checked_mul(2))
            .ok_or(LIMIT)?;
        if work > maximum_comparisons {
            return Err(LIMIT);
        }
        let names = if count == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(names, count) }
        };
        let templates = if count == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(templates, count) }
        };
        let parse = |i: usize| {
            let n = names[i];
            if !(1..=3).contains(&n.scope)
                || (n.scope != 2 && (n.domain_length != 0 || !n.domain.is_null()))
            {
                return Err(ARG);
            }
            let bytes = |p: *const u8, n: usize| {
                if n > 1024 || !snapshots::array(&roots, p, n) {
                    return Err(ARG);
                }
                Ok(if n == 0 {
                    &[]
                } else {
                    unsafe { slice::from_raw_parts(p, n) }
                })
            };
            let item = bytes(n.item, n.item_length)?;
            let domain = bytes(n.domain, n.domain_length)?;
            if item.is_empty() || (n.scope == 2 && domain.is_empty()) {
                return Err(ARG);
            }
            let name = match n.scope {
                1 => ObjectName::VmdSpecific(item),
                2 => ObjectName::DomainSpecific {
                    domain_id: domain,
                    item_id: item,
                },
                _ => ObjectName::AssociationSpecific(item),
            };
            let template = templates[i];
            if !candidates::valid_member(&roots, template.member) {
                return Err(ARG);
            }
            let member = candidates::parse_member(&roots, template.member, 1024, 32)?;
            let flags =
                TriggerOptions::from_wire(u8::try_from(template.declaration).map_err(|_| ARG)?)
                    .map_err(|_| ARG)?;
            Ok(state.runtime.activation_event_binding(
                i,
                BorrowedVariableSpecification {
                    name,
                    alternate_access: member.selection,
                },
                flags,
            ))
        };
        let mut required = 0;
        for i in 0..count {
            required += usize::from(parse(i)?.is_some());
        }
        if required > capacity {
            return Err(crate::OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
        }
        let mut written = 0;
        for (i, template) in templates.iter().enumerate() {
            if let Some(binding) = parse(i)? {
                let mut entry = *template;
                entry.member.index = binding.member.index;
                entry.member.source = binding.member.source;
                entry.member.has_reference = 0;
                entry.member.reference = crate::OpenIec61850Bytes {
                    data: core::ptr::null(),
                    length: 0,
                };
                entry.member.has_reason = 0;
                entry.member.reason = 0;
                entry.updated = 1;
                unsafe {
                    output.add(written).write(entry);
                }
                written += 1;
            }
        }
        unsafe {
            used.write(written);
        }
        Ok(())
    })
}
